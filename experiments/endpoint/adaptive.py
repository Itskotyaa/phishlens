import os
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
import sys, re, json, random, numpy as np
sys.path.insert(0,ROOT); os.chdir(ROOT)
from urllib.parse import urlsplit, urlunsplit
from phishlens.model import SSADetector, prepare_url
from phishlens.segmenter import segment
from phishlens.report import shared_platform_without_brand
from phishlens.reputation import ReputationLayer
d=dict(np.load('experiments/endpoint/scores.npz',allow_pickle=True))
M=SSADetector.load('models/e15_enriched'); REP=ReputationLayer.load('models/reputation.json')
LURE=re.compile(r'(log-?in|sign-?in|verify|verification|secure|security|account|update|confirm|wallet|support|auth|webscr|password|banking|unlock|recover|billing|payment)',re.I)
PATHS=['/','/about-us','/en/products/item-2041','/blog/2026/03/spring-collection','/news/','/catalog/shoes/','/contact','/services/consulting']
WORDS=['greenvalley','northpoint','brightlane','maplestudio','riverstone','sunfield','oakridge','bluecanyon','silverleaf','harborview']
def parts(u):
    s=urlsplit(u); g=segment(u); return s,g
def mk(s,netloc=None,path=None,query=None,scheme=None):
    return urlunsplit((scheme or s.scheme, netloc if netloc is not None else s.netloc, path if path is not None else s.path, query if query is not None else s.query, ''))
def edits(u, rng):
    s,g=parts(u); host=(g.host or '').lower(); out={}
    if not host or g.is_ip: return out
    lab=(g.registered_label or '').lower(); suf=g.suffix or ''
    sub=(g.subdomain or '')
    if s.scheme!='https': out['https']=mk(s,scheme='https')
    out['www']=mk(s,netloc=host[4:] if host.startswith('www.') else 'www.'+host)
    out['path']=mk(s,path=rng.choice(PATHS),query='')
    if s.query: out['noquery']=mk(s,query='')
    nl=LURE.sub('',host).replace('..','.').strip('.-'); np_=LURE.sub('',s.path)
    if nl!=host or np_!=s.path: out['nolure']=mk(s,netloc=nl if nl and '.' in nl else host,path=np_)
    if sub and sub!='www': out['nosub']=mk(s,netloc=g.registered_domain)
    if lab: out['platform']=mk(s,netloc=f'{lab}.pages.dev')
    if lab and suf!='com': out['tld_com']=mk(s,netloc=(sub+'.' if sub else '')+lab+'.com')
    if lab: out['neutral']=mk(s,netloc=(sub+'.' if sub else '')+rng.choice(WORDS)+'.'+suf)
    return out
FREE={'https','www','path','noquery','nolure','nosub','platform'}
def alarm_scores(urls):
    p=M.predict_proba([prepare_url(x) for x in urls])
    a=[]
    for x,pi in zip(urls,p):
        if pi<0.5 or REP.check(x)['trusted']: a.append(-1.0); continue
        if pi<0.85 and shared_platform_without_brand(x): a.append(-0.5); continue
        a.append(float(pi))
    return np.array(a), p
def attack(urls, allowed, budget=3, seed=0):
    rng=random.Random(seed); cur=list(urls); used=[[] for _ in urls]; done=np.zeros(len(urls),bool)
    hist=[]
    for step in range(budget):
        cands=[]; owners=[]; names=[]
        for i,u in enumerate(cur):
            if done[i]: continue
            for n,v in edits(u,rng).items():
                if n in allowed and n not in used[i]: cands.append(v); owners.append(i); names.append(n)
        if not cands: break
        sc,_=alarm_scores(cands)
        best={}
        for c,o,n,s_ in zip(cands,owners,names,sc):
            if o not in best or s_<best[o][0]: best[o]=(s_,c,n)
        for o,(s_,c,n) in best.items():
            cur[o]=c; used[o].append(n)
            if s_<0: done[o]=True
        hist.append(float(done.mean()))
    return hist, used, done
if __name__=='__main__':
    feed=d['FEED_url']; pf=d['FEED_pE']
    a0,_=alarm_scores(list(feed)); det=[u for u,s in zip(feed,a0) if s>=0]
    rng=np.random.default_rng(1)
    e3u=d['E3_url'][d['E3_y']==1]; samp=list(rng.choice(e3u,2500,replace=False))
    a1,_=alarm_scores(samp); det3=[u for u,s in zip(samp,a1) if s>=0][:2000]
    res={}
    for name,urls in [('FEED',det),('E3',det3)]:
        for mode,allowed in [('free',FREE),('all',FREE|{'tld_com','neutral'})]:
            hist,used,done=attack(urls,allowed)
            from collections import Counter
            first=Counter(u[0] for u,dn in zip(used,done) if dn and u)
            allc=Counter(x for u,dn in zip(used,done) if dn for x in u)
            res[f'{name}_{mode}']=dict(n=len(urls),evasion_by_budget=hist,edits_in_successful=dict(allc),first_edit=dict(first))
            print(name,mode,len(urls),[round(100*h,1) for h in hist],dict(allc),flush=True)
    json.dump(res,open('experiments/endpoint/adaptive.json','w'),indent=1)
