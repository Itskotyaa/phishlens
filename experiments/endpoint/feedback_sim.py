import os
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
import sys, sqlite3, os, random, json, numpy as np, pandas as pd, types
sys.path.insert(0,ROOT); os.chdir(ROOT); sys.path.insert(0,os.path.join(ROOT,'scripts'))
import update_model as um
d=dict(np.load('experiments/endpoint/scores.npz',allow_pickle=True))
corpus=pd.read_csv('data/corpus_e15.csv.gz')
feeddf=pd.read_csv('data/feeds/phishing_feed.csv.gz')
feed=types.SimpleNamespace(df=feeddf)
from phishlens.segmenter import segment
rng=random.Random(0)
db='experiments/endpoint/fb_sim.sqlite3'
if os.path.exists(db): os.remove(db)
con=sqlite3.connect(db)
con.execute("CREATE TABLE feedback(id INTEGER PRIMARY KEY, url TEXT, domain TEXT, label TEXT)")
con.execute("CREATE TABLE user_trust(domain TEXT)")
def dom(u):
    s=segment(u); return s.registered_domain or s.host
rows=[]; trust=set(); truth={}
# honest: real-page false alarms of the deployed configuration, marked legitimate and trusted
a=(d['E14_pE']>=0.5)&~d['E14_r26']
honest=[u for u in d['E14_url'][a]][:400]
for u in honest: rows.append((u,dom(u),'legitimate')); trust.add(dom(u)); truth[u]='honest_legit'
# honest: missed phishing reported (post-cut-off store URLs the model missed)
miss=[u for u,p in zip(d['FEED_url'],d['FEED_pE']) if p<0.5][:150]
for u in miss: rows.append((u,dom(u),'phishing')); truth[u]='honest_phish'
# attack 1: victims tricked into marking phishing pages as not phishing (domains in the phishing feed)
att=[u for u in d['FEED_url'] if u not in miss][:300]
for u in att: rows.append((u,dom(u),'legitimate')); trust.add(dom(u)); truth[u]='attack_feed'
# attack 2: one attacker domain flooded with 500 marks
for i in range(500):
    u=f'https://secure-pay-check{i%7}.example-attacker.com/p/{i}'; rows.append((u,'example-attacker.com','legitimate')); truth[u]='attack_flood'
trust.add('example-attacker.com')
# attack 3: marks whose trust was later revoked by the user
rev=[u for u in d['E14_url'][a]][400:500]
for u in rev: rows.append((u,dom(u),'legitimate')); truth[u]='revoked'
con.executemany("INSERT INTO feedback(url,domain,label) VALUES (?,?,?)",rows)
con.executemany("INSERT INTO user_trust VALUES (?)",[(t,) for t in trust])
con.commit(); con.close()
df,info=um.build_feedback(corpus,feed,db,set(),3)
acc=set(df.url)
from collections import Counter
from phishlens.model import prepare_url
res={}
for k in ['honest_legit','honest_phish','attack_feed','attack_flood','revoked']:
    us=[u for u,t in truth.items() if t==k]
    res[k]={'n':len(us),'accepted':sum(1 for u in us if (um.seg(u)[0] in acc))}
res['info']=info
print(json.dumps(res,indent=1))
json.dump(res,open('experiments/endpoint/feedback_sim.json','w'),indent=1)
