import os
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
import sys, os, json, csv, io, numpy as np, pandas as pd
from datetime import datetime, timezone
sys.path.insert(0,ROOT); os.chdir(ROOT)
from phishlens.model import SSADetector, prepare_url
from phishlens.report import shared_platform_without_brand
from phishlens.reputation import ReputationLayer
from phishlens.segmenter import segment
from phishlens.lexicons import ABUSED_SERVICES
from scipy.stats import binomtest
D=sys.argv[1]
def seg(u):
    try: return segment(u)
    except Exception: return None
def reg(u):
    s=seg(u); return (s.registered_domain or s.host or '').lower() if s else ''
def host(u):
    s=seg(u); h=(s.host or '').lower() if s else ''; return h[4:] if h.startswith('www.') else h
def plat(u):
    s=seg(u); return bool(s and (s.suffix_private or (s.registered_label or '').lower() in ABUSED_SERVICES))
corpus=pd.read_csv('data/corpus_e15.csv.gz')
train_dom=set(corpus.reg_domain[corpus.split=='train'].dropna())
all_dom=set(corpus.reg_domain.dropna())
corpus_urls=set(corpus.url)
store=pd.read_csv('data/feeds/phishing_feed.csv.gz')
store_urls=set(store.url)
P=SSADetector.load('models/ssa_csa'); E=SSADetector.load('models/e15_enriched')
REP=ReputationLayer.load('models/reputation.json')
def score(urls):
    urls=[prepare_url(u) for u in urls]
    pP=P.predict_proba(urls); pE=E.predict_proba(urls)
    rep=np.array([REP.check(u)['trusted'] for u in urls])
    caut=np.array([shared_platform_without_brand(u) for u in urls])
    return urls,pP,pE,rep,caut
def flags(pP,pE,rep,caut):
    return {'P':pP>=0.5,'E':pE>=0.5,'dep':(pE>=0.5)&~rep,'depc':(pE>=0.5)&~rep&~(caut&(pE<0.85))}
from math import sqrt
def wil(k,n,z=1.96):
    if n==0: return (0,0)
    p=k/n; c=(p+z*z/(2*n))/(1+z*z/n); h=z*sqrt(p*(1-p)/n+z*z/(4*n*n))/(1+z*z/n); return round(100*(c-h),1),round(100*(c+h),1)
def summ(f,n):
    return {k:{'pct':round(100*v.mean(),2),'k':int(v.sum()),'ci':wil(int(v.sum()),n)} for k,v in f.items()}
res={}
CUT=int(datetime(2026,9,20,tzinfo=timezone.utc).timestamp())
# ---------- phishing: OpenPhish weekly drift (store part from Sep 23 + new history)
op=[]
st=store[store.first_seen>=CUT][['url','first_seen']]
op.append(st)
p_new=os.path.join(D,'openphish_after_oct2.csv')
if os.path.exists(p_new):
    nw=pd.read_csv(p_new); nw=nw[~nw.url.isin(store_urls)]; op.append(nw)
op=pd.concat(op).drop_duplicates('url')
op=op[~op.url.isin(corpus_urls)]
op['reg']=[reg(u) for u in op.url]
op=op[~op.reg.isin(train_dom)].reset_index(drop=True)
urls,pP,pE,rep,caut=score(op.url)
f=flags(pP,pE,rep,caut)
op['week']=((op.first_seen-CUT)//(7*86400)).astype(int)
weeks={}
for w,g in op.groupby('week'):
    idx=g.index.to_numpy()
    weeks[int(w)]={'n':len(idx),**{k:round(100*v[idx].mean(),2) for k,v in f.items()}}
res['openphish_weekly']=weeks
res['openphish_all']={'n':len(op),**summ(f,len(op)),'first':int(op.first_seen.min()),'last':int(op.first_seen.max())}
late=(op.first_seen>=int(datetime(2026,10,3,tzinfo=timezone.utc).timestamp())).to_numpy()
res['openphish_after_oct3']={'n':int(late.sum()),**summ({k:v[late] for k,v in f.items()},int(late.sum()))}
res['openphish_platform_share']=round(100*np.mean([plat(u) for u in urls]),1)
# ---------- PhishStats
ps=os.path.join(D,'phishstats.csv')
if os.path.exists(ps):
    lines=[l for l in open(ps,encoding='utf-8',errors='ignore') if not l.startswith('#') and l.strip()]
    rows=list(csv.reader(lines))
    df=pd.DataFrame([r[:4] for r in rows if len(r)>=3],columns=['date','score','url','ip'][:4] if len(rows[0])>=4 else ['date','score','url'])
    df['score']=pd.to_numeric(df.score,errors='coerce')
    df=df[df.url.str.startswith('http')].drop_duplicates('url')
    df['t']=pd.to_datetime(df.date,errors='coerce',utc=True)
    df=df[(df.t>=pd.Timestamp('2026-09-20',tz='UTC'))]
    df=df[~df.url.isin(corpus_urls)&~df.url.isin(store_urls)]
    df['reg']=[reg(u) for u in df.url]
    df=df[~df.reg.isin(train_dom)].reset_index(drop=True)
    res['phishstats_raw_after_cut']=len(df)
    for thr in [5,7,9]:
        g=df[df.score>=thr].reset_index(drop=True)
        if len(g)==0: continue
        u_,a,b,c_,d_=score(g.url); ff=flags(a,b,c_,d_)
        res[f'phishstats_score{thr}']={'n':len(g),**summ(ff,len(g)),'dates':[str(g.t.min()),str(g.t.max())],
            'overlap_openphish_urls':int(g.url.isin(set(op.url)).sum()),'platform_share':round(100*np.mean([plat(x) for x in u_]),1)}
# ---------- Phishing.Database
for name in ['phishdb_new_today.txt','phishdb_new_today_alt.txt','phishdb_active.txt']:
    pth=os.path.join(D,name)
    if not os.path.exists(pth): continue
    us=[l.strip() for l in open(pth,encoding='utf-8',errors='ignore') if l.startswith('http')]
    us=list(dict.fromkeys(us)); n0=len(us)
    us=[u for u in us if u not in corpus_urls and u not in store_urls]
    us=[u for u in us if reg(u) not in train_dom]
    if name=='phishdb_active.txt' and len(us)>20000:
        rng=np.random.default_rng(0); us=list(rng.choice(us,20000,replace=False))
    if not us: continue
    u_,a,b,c_,d_=score(us); ff=flags(a,b,c_,d_)
    res[name]={'n_raw':n0,'n':len(us),**summ(ff,len(us)),'overlap_openphish':int(pd.Series(us).isin(set(op.url)).sum())}
# ---------- Show HN legitimate
sh=os.path.join(D,'showhn_2026.csv')
if os.path.exists(sh):
    df=pd.read_csv(sh).drop_duplicates('url')
    df=df[df.url.str.startswith('http')]
    ph_urls=corpus_urls|store_urls; ph_hosts=set(host(u) for u in set(corpus.url[corpus.label==1])|store_urls)
    df['h']=[host(u) for u in df.url]; df['reg']=[reg(u) for u in df.url]
    n0=len(df)
    df=df[~df.url.isin(ph_urls)&~df.h.isin(ph_hosts)]
    df=df[~df.reg.isin(all_dom)].reset_index(drop=True)
    df['plat']=[plat(u) for u in df.url]
    u_,a,b,c_,d_=score(df.url); ff=flags(a,b,c_,d_)
    res['showhn_all']={'n_raw':n0,'n':len(df),**summ(ff,len(df))}
    m=df.plat.to_numpy()
    res['showhn_platform']={'n':int(m.sum()),**summ({k:v[m] for k,v in ff.items()},int(m.sum()))}
    a_,b_=ff['dep'][m],ff['depc'][m]; n01=int((a_&~b_).sum()); n10=int((~a_&b_).sum())
    res['showhn_platform']['mcnemar_caution']=[n01,n10,binomtest(min(n01,n10),n01+n10,0.5).pvalue if n01+n10 else 1.0]
    after=(df.created>=int(datetime(2026,10,4,tzinfo=timezone.utc).timestamp())).to_numpy()
    res['showhn_platform_after_freeze']={'n':int((m&after).sum()),**summ({k:v[m&after] for k,v in ff.items()},int((m&after).sum()))}
    res['showhn_nonplatform']={'n':int((~m).sum()),**summ({k:v[~m] for k,v in ff.items()},int((~m).sum()))}
    df['pE']=b; df['dep']=ff['dep']; df['depc']=ff['depc']; df['caut']=d_
    df['suffix']=[ (seg(u).suffix if seg(u) else '') for u in df.url]
    res['showhn_platform_by_suffix']=df[m].groupby('suffix').agg(n=('url','size'),dep=('dep','mean'),depc=('depc','mean')).sort_values('n',ascending=False).head(12).round(3).reset_index().to_dict('records')
    df[m&ff['depc']].sort_values('pE',ascending=False).to_csv('experiments/endpoint/showhn_platform_alarms.csv',index=False)
json.dump(res,open('experiments/endpoint/tests2.json','w'),indent=1,default=str)
print(json.dumps(res,indent=1,default=str)[:6000])
