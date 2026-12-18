"""TwinShield Threat Intelligence: local, noncommercial prototype.
Register bp in the existing Flask app. No third-party Python dependency beyond Flask.
"""
import base64
import ipaddress
import json
import os
import re
import threading
import time
from collections import deque, OrderedDict
from urllib.parse import urlsplit, urlencode, quote
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError
from flask import Blueprint, jsonify, request, Response

bp = Blueprint('threat_intel', __name__)
API = 'https://www.virustotal.com/api/v3/'
lock = threading.Lock()
calls = deque()
cache = OrderedDict()

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

opener = build_opener(NoRedirect())

class Problem(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status

def public_host(value):
    value = value.lower().rstrip('.')
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        if (len(value) > 253 or '.' not in value or
            not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?', value) or
            any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p) for p in value.split('.')) or
            value.rsplit('.', 1)[-1].isdigit() or
            value.endswith(('.local', '.localhost', '.internal', '.test', '.invalid', '.example', '.onion', '.home', '.lan'))):
            raise Problem('Enter a public DNS name or public IP address.')
        return value
    if not ip.is_global or ip.is_multicast:
        raise Problem('Private, reserved or local IP addresses are not supported.')
    return str(ip)

def normalize(kind, value):
    if not isinstance(value, str) or not value or len(value) > 2048 or re.search(r'[\x00-\x20\x7f]', value):
        raise Problem('Enter a valid public indicator without spaces.')
    if kind == 'file':
        if not re.fullmatch(r'[0-9a-fA-F]{64}', value):
            raise Problem('Enter a 64-character SHA-256 hash.')
        return value.lower()
    if kind == 'ip':
        try:
            return public_host(str(ipaddress.ip_address(value)))
        except ValueError:
            raise Problem('Enter a public IPv4 or IPv6 address.')
    if kind == 'domain':
        host = public_host(value)
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return host
        raise Problem('Choose IP address mode for IP addresses.')
    if kind != 'url':
        raise Problem('Unknown indicator type.')
    try:
        u = urlsplit(value)
        if (u.scheme not in ('http', 'https') or not u.hostname or u.username is not None or
            u.password is not None or u.query or u.fragment or '?' in value or '#' in value or '\\' in value or
            u.port not in (None, 80, 443)):
            raise ValueError()
        public_host(u.hostname)
    except ValueError:
        raise Problem('Use a public HTTP(S) URL without credentials, query parameters, fragments or unusual ports.')
    return value

def upstream(path, data=None, cached=False):
    key = os.environ.get('VT_API_KEY', '').strip()
    if not key:
        raise Problem('VirusTotal API key is not configured on the server.', 503)
    if os.environ.get('VT_USAGE', '') not in ('academic', 'licensed'):
        raise Problem('Set VT_USAGE=academic for a noncommercial demo, or licensed if you have a suitable agreement.', 503)
    now = time.monotonic()
    with lock:
        if cached and path in cache and now - cache[path][0] < 60:
            return cache[path][1], True
        while calls and now - calls[0] >= 86400:
            calls.popleft()
        if len(calls) >= 500 or sum(now - t < 60 for t in calls) >= 4:
            raise Problem('Local API quota reached. Wait at least one minute or until the daily quota resets.', 429)
        calls.append(now)
    req = Request(API + path, data=data, headers={'x-apikey': key, 'Accept': 'application/json',
        **({'Content-Type': 'application/x-www-form-urlencoded'} if data is not None else {})})
    try:
        with opener.open(req, timeout=15) as res:
            raw = res.read(4 * 1024 * 1024 + 1)
            if len(raw) > 4 * 1024 * 1024:
                raise Problem('Provider response too large.', 502)
            result = json.loads(raw)['data']
    except HTTPError as e:
        messages = {400:'Provider rejected this indicator.', 401:'Invalid VirusTotal API key.',
                    403:'Your API key does not have access to this endpoint.', 404:'No existing report found.',
                    429:'VirusTotal quota reached. Try again later.'}
        raise Problem(messages.get(e.code, 'VirusTotal is temporarily unavailable.'), e.code if e.code in messages else 502)
    except (URLError, TimeoutError, OSError, ValueError, KeyError, TypeError):
        raise Problem('Could not read the provider response. Check internet access and try again.', 502)
    if cached:
        with lock:
            cache[path] = (now, result)
            cache.move_to_end(path)
            while len(cache) > 64:
                cache.popitem(last=False)
    return result, False

def summarize(obj, kind, value, cached=False, analysis=False):
    a = obj.get('attributes', {})
    stats = a.get('stats' if analysis else 'last_analysis_stats') or {}
    results = a.get('results' if analysis else 'last_analysis_results') or {}
    stats = {str(k): v for k, v in stats.items() if type(v) is int and v >= 0}
    rows = [{'engine': r.get('engine_name') or k, 'category': r.get('category') or 'unknown',
             'result': r.get('result'), 'method': r.get('method')} for k,r in results.items() if isinstance(r, dict)]
    rank = {'malicious':0, 'suspicious':1, 'harmless':2, 'undetected':3}
    rows.sort(key=lambda r: (rank.get(r['category'], 4), str(r['engine']).lower()))
    props = {k:a[k] for k in ('reputation','categories','last_http_response_code','last_final_url','sha256','size','type_description','times_submitted','total_votes','tags') if k in a}
    return {'provider':'VirusTotal', 'kind':kind, 'target':value, 'cached':cached,
            'status':a.get('status','completed') if analysis else ('completed' if stats or rows else 'no_results'),
            'analysis_date':a.get('date' if analysis else 'last_analysis_date'), 'stats':stats, 'engines':rows,
            'properties':props, 'analysis_id':obj.get('id') if analysis else None}

@bp.before_request
def local_only():
    # A local demo, not a public API. Protect the key/quota from remote callers.
    if request.remote_addr not in ('127.0.0.1', '::1') or request.host.split(':')[0] not in ('127.0.0.1', 'localhost'):
        return jsonify(error='Threat intelligence is restricted to localhost.'), 403
    if request.method == 'POST' and request.headers.get('Origin') not in (None, request.host_url.rstrip('/')):
        return jsonify(error='Cross-origin requests are not allowed.'), 403

@bp.post('/api/threat-intelligence')
def lookup():
    try:
        if not request.is_json or (request.content_length or 0) > 8192:
            raise Problem('Expected a small JSON request.')
        d = request.get_json(silent=True)
        if not isinstance(d, dict) or d.get('consent') is not True:
            raise Problem('Confirm that the indicator may be shared with VirusTotal.')
        kind, action = d.get('kind'), d.get('action','lookup')
        value = normalize(kind, d.get('value',''))
        if action == 'submit' and kind == 'url':
            obj, _ = upstream('urls', urlencode({'url':value}).encode())
            return jsonify(provider='VirusTotal', status='queued', target=value, kind=kind, analysis_id=obj['id'])
        if action == 'poll' and kind == 'url':
            aid = d.get('analysis_id','')
            if not isinstance(aid, str) or not re.fullmatch(r'[A-Za-z0-9_=-]{1,512}', aid):
                raise Problem('Invalid analysis ID.')
            obj, _ = upstream('analyses/' + quote(aid, safe=''))
            return jsonify(summarize(obj, kind, value, analysis=True))
        if action != 'lookup':
            raise Problem('Unsupported operation.')
        collection = {'url':'urls','domain':'domains','ip':'ip_addresses','file':'files'}[kind]
        identifier = base64.urlsafe_b64encode(value.encode()).decode().rstrip('=') if kind == 'url' else quote(value,safe='')
        try:
            obj, hit = upstream(collection + '/' + identifier, cached=True)
        except Problem as e:
            if e.status == 404:
                return jsonify(provider='VirusTotal',status='unknown',kind=kind,target=value,stats={},engines=[],properties={})
            raise
        return jsonify(summarize(obj, kind, value, hit))
    except Problem as e:
        return jsonify(error=str(e)), e.status

@bp.get('/threat-intelligence')
def console():
    return Response(PAGE, mimetype='text/html', headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'})

PAGE = r'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>TwinShield AI | Threat Intelligence</title><style>
:root{color-scheme:dark;--bg:#080e1a;--panel:#101d2d;--line:#293b50;--mint:#52e4c4;--muted:#a7b7ca}*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at top right,#143546,transparent 44%),var(--bg);color:#eef5ff;font:15px/1.55 system-ui,sans-serif}header{border-bottom:1px solid var(--line);padding:18px max(5vw,16px);display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap}a{color:var(--mint)}main{max-width:1150px;margin:auto;padding:38px 20px 70px}h1{font-size:clamp(30px,5vw,52px);letter-spacing:-1.6px;margin:8px 0}h2{font-size:20px}p{color:var(--muted)}.eyebrow{font-size:12px;letter-spacing:2px;color:var(--mint);font-weight:700}.panel{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:23px;margin:18px 0}label{display:block;margin:12px 0 6px}input:not([type=checkbox]),select,button{font:inherit;border:1px solid var(--line);border-radius:9px;background:#0a1423;color:#eef5ff;padding:12px}input:not([type=checkbox]),select{width:100%}button{cursor:pointer;font-weight:650;transition:transform .15s,background .15s}button.primary{background:var(--mint);color:#07141b;border-color:var(--mint)}button:hover:not(:disabled){transform:translateY(-2px)}button:disabled{opacity:.45;cursor:not-allowed}button:focus-visible,input:focus-visible,select:focus-visible,a:focus-visible{outline:2px solid var(--mint);outline-offset:3px}.actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:18px}.summary{display:grid;grid-template-columns:150px 1fr;gap:25px;align-items:center}.ring{width:145px;aspect-ratio:1;display:grid;place-items:center;border-radius:50%;background:conic-gradient(var(--mint) 0deg,#293b50 0deg);position:relative}.ring:before{content:'';position:absolute;inset:10px;border-radius:50%;background:var(--panel)}.ring div{z-index:1;text-align:center}.ring strong{display:block;font-size:34px}.muted,small{color:var(--muted)}.counts{display:grid;grid-template-columns:repeat(auto-fit,minmax(125px,1fr));gap:10px}.count{background:#0a1423;border:1px solid var(--line);padding:12px;border-radius:10px}.count strong{display:block;font-size:24px}.bad{color:#ff818e}.warn{color:#ffc56b}.good{color:var(--mint)}.tablewrap{overflow:auto;max-height:540px}table{width:100%;border-collapse:collapse;min-width:520px}th,td{text-align:left;padding:12px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}th{position:sticky;top:0;background:#18283a}dl{display:grid;grid-template-columns:minmax(110px,1fr) 3fr;gap:10px}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere;white-space:pre-wrap}.busy:after{content:'';display:block;height:4px;margin-top:12px;background:linear-gradient(90deg,#293b50,var(--mint),#293b50);background-size:200% 100%;animation:scan 1.2s linear infinite}@keyframes scan{to{background-position:200% 0}}[hidden]{display:none!important}@media(max-width:580px){.summary{grid-template-columns:1fr}main{padding:20px 12px}.panel{padding:15px}}@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
</style></head><body><header><strong>TwinShield <span class="good">AI</span> / Threat Intelligence</strong><nav><a href="/#scanner">Website Analyzer</a> · <a href="/">Home</a></nav></header><main><div class="eyebrow">THREAT INTELLIGENCE / LOCAL DEMO</div><h1>Know your exposure.</h1><p>Look up real security-vendor reports, domains, IP addresses and file hashes. Powered by VirusTotal when configured.</p><section class="panel"><form id="form"><label for="kind">Indicator type</label><select id="kind"><option value="url">Website URL</option><option value="domain">Domain</option><option value="ip">IP address</option><option value="file">File SHA-256</option></select><label for="value">Public indicator</label><input id="value" required maxlength="2048" placeholder="https://example.com/" autocomplete="off" spellcheck="false"><div id="filebox" hidden><label for="file">Or calculate a file hash locally (max 32 MB)</label><input type="file" id="file"><small>File contents stay in your browser. Only the hash is sent if you request a lookup.</small></div><label><input id="consent" type="checkbox" required> I understand this indicator will be shared with VirusTotal and may become part of its dataset. No confidential or personal data.</label><div class="actions"><button class="primary" id="search" type="submit">Look up report</button><button type="button" id="submit" hidden>Request fresh URL scan</button><button type="button" id="poll" hidden>Check scan status</button></div></form><p id="status" role="status">Ready. Existing reports may be older than today's date.</p></section><section class="panel" id="report" hidden><div class="summary"><div class="ring" id="ring"><div><strong id="ratio">—</strong><small>Flagged / reported</small></div></div><div><div class="eyebrow">VENDOR DETECTION SUMMARY</div><h2 id="verdict"></h2><p id="target" style="overflow-wrap:anywhere"></p><p id="date"></p></div></div><div id="counts" class="counts"></div><p>Flagged = malicious + suspicious. Reported includes all returned result categories, including errors or unsupported checks. No detections does not prove safety. These are not TwinShield vulnerability scores.</p></section><section class="panel" id="vendors" hidden><h2>Security vendors' analysis</h2><label for="filter">Filter vendor results</label><select id="filter"><option value="all">All results</option><option value="flagged">Flagged only</option><option value="harmless">Harmless</option><option value="undetected">Undetected</option></select><div class="tablewrap"><table><thead><tr><th>Security vendor</th><th>Category</th><th>Detection label</th><th>Method</th></tr></thead><tbody id="rows"></tbody></table></div></section><section class="panel" id="details" hidden><h2>Technical properties</h2><dl id="props"></dl><button id="download" type="button">Download JSON report</button></section><p>Independent TwinShield prototype. VirusTotal is a third-party data provider; its verdicts are not generated by TwinShield. Source-code checks and What-If simulations remain available in the original website.</p></main><script>
const $=id=>document.getElementById(id);let result=null, pending=null, busy=false;
const placeholders={url:'https://example.com/',domain:'example.com',ip:'8.8.8.8',file:'64-character SHA-256 hash'};
function clear(){result=null;pending=null;['report','vendors','details','submit','poll'].forEach(x=>$(x).hidden=true);$('status').textContent='Ready.'}
$('kind').onchange=()=>{clear();$('value').value='';$('value').placeholder=placeholders[$('kind').value];$('filebox').hidden=$('kind').value!=='file'};
$('value').oninput=clear;$('consent').onchange=()=>{if(!$('consent').checked)clear()};
$('file').onchange=async()=>{clear();const f=$('file').files[0];if(!f)return;try{if(f.size>32*1024*1024)throw Error('Choose a file no larger than 32 MB.');if(!crypto.subtle)throw Error('Local hashing requires localhost or HTTPS.');$('status').textContent='Calculating SHA-256 locally…';const hash=await crypto.subtle.digest('SHA-256',await f.arrayBuffer());if($('kind').value!=='file'||$('file').files[0]!==f)return;$('value').value=Array.from(new Uint8Array(hash),x=>x.toString(16).padStart(2,'0')).join('');$('status').textContent='Hash calculated. Click Look up report to query VirusTotal.'}catch(e){$('status').textContent=e.message}};
function node(tag,text,cls){const n=document.createElement(tag);n.textContent=text??'—';if(cls)n.className=cls;return n}
function drawRows(){const tbody=$('rows');tbody.replaceChildren();const f=$('filter').value;const rows=result.engines.filter(r=>f==='all'||(f==='flagged'?['malicious','suspicious'].includes(r.category):r.category===f));for(const r of rows){const tr=node('tr');tr.append(node('td',r.engine),node('td',r.category,r.category==='malicious'?'bad':r.category==='suspicious'?'warn':r.category==='harmless'?'good':''),node('td',r.result),node('td',r.method));tbody.append(tr)}if(!rows.length){const tr=node('tr'),td=node('td','No vendor results in this view.');td.colSpan=4;tr.append(td);tbody.append(tr)}}
function render(r){result=r;const s=r.stats||{},total=Object.values(s).reduce((a,b)=>a+b,0),flag=(s.malicious||0)+(s.suspicious||0);$('report').hidden=false;$('vendors').hidden=false;$('details').hidden=false;$('ratio').textContent=total?`${flag}/${total}`:'—';$('ring').style.background=`conic-gradient(${flag?'#ff818e':'#52e4c4'} ${total?(flag?flag/total*360:360):0}deg,#293b50 0deg)`;$('verdict').textContent=!total?'No aggregate verdict available':flag?'Security vendors flagged this indicator':'No malicious or suspicious verdicts in this report';$('target').textContent=r.target;$('date').textContent=(r.analysis_date?'Provider analysis: '+new Date(r.analysis_date*1000).toLocaleString():'Provider analysis date unavailable')+(r.cached?' · local cached response':'');$('counts').replaceChildren();for(const [k,v] of Object.entries(s)){const c=node('div',null,'count');c.textContent='';c.append(node('span',k),node('strong',v,k==='malicious'?'bad':k==='suspicious'?'warn':''));$('counts').append(c)}$('filter').value='all';drawRows();$('props').replaceChildren();for(const [k,v] of Object.entries(r.properties||{})){$('props').append(node('dt',k.replaceAll('_',' ')),node('dd',typeof v==='object'?JSON.stringify(v,null,2):String(v)))}if(!$('props').children.length)$('props').append(node('dt','Properties'),node('dd','Not provided in this report.'))}
async function run(action){if(busy||!$('form').reportValidity())return;const kind=$('kind').value,value=$('value').value.trim();busy=true;['kind','value','file','consent','search','submit','poll'].forEach(x=>$(x).disabled=true);$('status').classList.add('busy');$('status').textContent='Contacting VirusTotal…';if(action!=='poll'){['report','vendors','details'].forEach(x=>$(x).hidden=true);result=null;pending=null;$('poll').hidden=true;$('submit').hidden=true}try{const response=await fetch('/api/threat-intelligence',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({kind,value,action,consent:true,analysis_id:pending})});const r=await response.json();if(!response.ok)throw Error(r.error||'Request failed.');if(r.status==='unknown'){$('status').textContent='No existing report. Unknown is not safe or malicious.';$('submit').hidden=kind!=='url';return}if(['queued','in-progress'].includes(r.status)){pending=r.analysis_id||pending;$('poll').hidden=false;$('status').textContent='Scan pending. Wait before clicking Check scan status; API quota applies.';return}pending=null;$('poll').hidden=true;$('submit').hidden=kind!=='url';render(r);$('status').textContent='Report received from VirusTotal.'}catch(e){$('status').textContent=e.message;if(kind==='url'&&action==='submit')$('submit').hidden=false}finally{busy=false;['kind','value','file','consent','search','submit','poll'].forEach(x=>$(x).disabled=false);$('status').classList.remove('busy')}}
$('form').onsubmit=e=>{e.preventDefault();run('lookup')};$('submit').onclick=()=>{if(confirm('Submit this public URL to VirusTotal for analysis?'))run('submit')};$('poll').onclick=()=>run('poll');$('filter').onchange=drawRows;$('download').onclick=()=>{if(!result)return;const u=URL.createObjectURL(new Blob([JSON.stringify(result,null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=u;a.download='twinshield-threat-report.json';a.click();setTimeout(()=>URL.revokeObjectURL(u),1000)};
</script></body></html>'''
