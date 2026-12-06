import os
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
import sys, json, numpy as np, pandas as pd
sys.path.insert(0,ROOT); os.chdir(ROOT)
from phishlens.model import SSADetector, prepare_url
from phishlens.report import shared_platform_without_brand
from phishlens.reputation import ReputationLayer
from phishlens.segmenter import segment
from scipy.stats import binomtest
src=sys.argv[1]
df=pd.read_csv(src).drop_duplicates('url').reset_index(drop=True)
def host(u):
    s=segment(u); h=(s.host or '').lower(); return h[4:] if h.startswith('www.') else h
corpus=pd.read_csv('data/corpus_e15.csv.gz'); feed=pd.read_csv('data/feeds/phishing_feed.csv.gz')
ph_urls=set(corpus.url[corpus.label==1])|set(feed.url)
ph_hosts=set(host(u) for u in ph_urls)
d=json.load(open('models/reputation.json')); REP17=ReputationLayer(set(d['domains']),set(d['blocked_hosts']))
REP26=ReputationLayer.load('models/reputation.json')
urls=[prepare_url(u) for u in df.url]
df['purl']=urls
df['h']=[host(u) for u in urls]
df['r17']=[REP17.check(u)['trusted'] for u in urls]; df['r26']=[REP26.check(u)['trusted'] for u in urls]
drop_exact=df.url.isin(ph_urls)|df.purl.isin(ph_urls)
drop_host=df.h.isin(ph_hosts)&~df.r26
print('raw',len(df),'drop exact',int(drop_exact.sum()),'drop host',int((drop_host&~drop_exact).sum()))
df=df[~drop_exact&~drop_host].reset_index(drop=True)
urls=list(df.purl)
P=SSADetector.load('models/ssa_csa'); E=SSADetector.load('models/e15_enriched')
df['pP']=P.predict_proba(urls); df['pE']=E.predict_proba(urls)
df['caut']=[shared_platform_without_brand(u) for u in urls]
def alarm(m,rep=None,c=False):
    p=df['p'+m].to_numpy(); a=p>=0.5
    if rep: a&=~df[rep].to_numpy()
    if c: a&=~(df.caut.to_numpy()&(p<0.85))
    return a
res={'n':len(df),'by_category':{},'configs':{}}
for m in 'PE':
    for rep in [None,'r17','r26']:
        for c in [False,True]:
            a=alarm(m,rep,c); res['configs'][f'{m}|{rep}|{c}']=float(100*a.mean())
dep=alarm('E','r26',True); dep0=alarm('E','r26',False)
res['red_deployed']=float(100*(dep0&(df.pE>=0.85)).mean())
for cat,g in df.groupby('category'):
    idx=g.index.to_numpy(); res['by_category'][cat]={'n':len(g),'P':float(100*alarm('P')[idx].mean()),'deployed':float(100*dep[idx].mean())}
wiki=df.page.str.contains('wikipedia').to_numpy()
res['without_wikipedia']={'n':int((~wiki).sum()),'P':float(100*alarm('P')[~wiki].mean()),'deployed':float(100*dep[~wiki].mean())}
res['wikipedia']={'n':int(wiki.sum()),'P':float(100*alarm('P')[wiki].mean()),'deployed':float(100*dep[wiki].mean())}
a,b=alarm('P'),alarm('E'); res['mcnemar_P_E']=[int((a&~b).sum()),int((~a&b).sum())]
a,b=dep0,dep; res['mcnemar_caution']=[int((a&~b).sum()),int((~a&b).sum())]
print(json.dumps(res,indent=1))
df[dep].sort_values('pE',ascending=False)[['url','page','category','pE','pP']].to_csv('experiments/endpoint/newset_alarms.csv',index=False)
df.to_csv('experiments/endpoint/newset_scored.csv',index=False)
json.dump(res,open('experiments/endpoint/newset.json','w'),indent=1)
