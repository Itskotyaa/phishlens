import os
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
import sys, json, numpy as np, pandas as pd
sys.path.insert(0,ROOT); os.chdir(ROOT)
exec(open('experiments/endpoint/eval_tests2.py').read().split("res={}")[0].replace("D=sys.argv[1]","D=''+os.path.join(ROOT,'scripts','windows','newdata')+''"))
res={}
def run(name, urls, extra=None):
    urls=list(dict.fromkeys(u.strip() for u in urls if isinstance(u,str) and u.strip().startswith('http')))
    n0=len(urls)
    urls=[u for u in urls if u not in corpus_urls and u not in store_urls]
    urls=[u for u in urls if reg(u) not in train_dom]
    if not urls: return
    u,pP,pE,rep,caut=score(urls); f=flags(pP,pE,rep,caut)
    r={'n_raw':n0,'n':len(u),**summ(f,len(u)),'platform_share':round(100*np.mean([plat(x) for x in u]),1),
       'bare_share':round(100*np.mean([(seg(x).path in ('','/') and not seg(x).query) if seg(x) else False for x in u]),1)}
    if extra: r.update(extra)
    res[name]=r
    print(name, r['n'], {k:r[k]['pct'] for k in f}, flush=True)
ps=json.load(open(D+'/phishstats_api.json'))
df=pd.DataFrame(ps)
for thr in [5,7]:
    g=df[df.score>=thr]
    run(f'phishstats_score{thr}', g.url, {'dates':[min(g.date),max(g.date)]})
cp=pd.DataFrame(json.load(open(D+'/certpl_domains.json')))
cp['t']=pd.to_datetime(cp.InsertDate,utc=True)
g=cp[cp.t>=pd.Timestamp('2026-09-20',tz='UTC')]
run('certpl_after_cutoff', ['http://'+d.strip()+'/' for d in g.DomainAddress], {'dates':[str(g.t.min()),str(g.t.max())]})
run('phishunt', [l for l in open(D+'/phishunt_feed.txt',encoding='utf-8',errors='ignore')])
json.dump(res,open('experiments/endpoint/indep.json','w'),indent=1,default=str)
