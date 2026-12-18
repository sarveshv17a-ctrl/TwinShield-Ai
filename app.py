from flask import Flask, render_template, request, jsonify, g
import sqlite3, json, os

app=Flask(__name__)

from threat_intel import bp as threat_bp
app.register_blueprint(threat_bp)

from analyzer import bp
app.register_blueprint(bp)
app.config["MAX_CONTENT_LENGTH"] = 12 * 1024 * 1024
DB=os.path.join(app.root_path,'reports.db')
RULES=[('firewall','Firewall disabled',20,'Enable the firewall to filter unwanted network traffic.'),('password','Weak passwords',15,'Use long unique passwords and a password manager.'),('updates','Missing updates',15,'Install supported security updates.'),('encryption','Encryption disabled',12,'Enable encryption for sensitive data and connections.'),('mfa','MFA disabled',18,'Enable multi-factor authentication.'),('backup','No backups',10,'Maintain tested, separate backups.'),('segmentation','Flat network',10,'Separate guest and sensitive devices into network segments.')]
SCENARIOS={'Home': ['firewall','password','updates'], 'Small business':['firewall','backup','segmentation'], 'College':['updates','encryption','mfa']}
def assess(config):
    risks=[dict(key=k,title=t,points=p,fix=f) for k,t,p,f in RULES if config.get(k) is not True]
    return dict(score=100-sum(r['points'] for r in risks),risks=risks)
def db():
    if 'db' not in g:
        g.db=sqlite3.connect(DB); g.db.row_factory=sqlite3.Row
        g.db.execute('CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, created TEXT DEFAULT CURRENT_TIMESTAMP, scenario TEXT, before_score INTEGER, after_score INTEGER, details TEXT)')
    return g.db
@app.teardown_appcontext
def close(e):
    if 'db' in g: g.db.close()
@app.get('/')
def home(): return render_template('index.html',rules=RULES,scenarios=SCENARIOS)
@app.post('/api/assess')
def assessment():
    d=request.get_json(silent=True) or {}; c=d.get('config')
    if not isinstance(c,dict): return jsonify(error='Invalid configuration'),400
    return jsonify(assess(c))
@app.post('/api/report')
def report():
    d=request.get_json(silent=True) or {}; a=d.get('before'); b=d.get('after'); s=d.get('scenario')
    if not isinstance(a,dict) or not isinstance(b,dict) or s not in SCENARIOS: return jsonify(error='Invalid report'),400
    x,y=assess(a),assess(b); conn=db(); conn.execute('INSERT INTO reports(scenario,before_score,after_score,details) VALUES(?,?,?,?)',(s,x['score'],y['score'],json.dumps(y['risks']))); conn.commit(); return jsonify(ok=True)
@app.get('/api/reports')
def reports(): return jsonify([dict(r) for r in db().execute('SELECT * FROM reports ORDER BY id DESC LIMIT 100')])
@app.post('/api/explain')
def explain():
    d=request.get_json(silent=True) or {}; rule=next((r for r in RULES if r[0]==d.get('key')),None)
    if not rule: return jsonify(error='Unknown risk'),400
    fallback=rule[1]+'. '+rule[3]+' This is a simulated assessment, not a real network scan.'
    if os.getenv('OPENAI_API_KEY'):
        try:
            from openai import OpenAI
            result=OpenAI(timeout=15,max_retries=0).responses.create(model=os.getenv('OPENAI_MODEL','gpt-4.1-mini'),input='Explain this predefined virtual cybersecurity risk to a beginner in 3 short sentences. Do not change the score or claim real scanning: '+fallback)
            return jsonify(text=result.output_text,source='AI-generated explanation')
        except Exception: pass
    return jsonify(text=fallback,source='Predefined explanation')
if __name__=='__main__': app.run(host='127.0.0.1',port=5000)
