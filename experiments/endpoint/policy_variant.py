import os
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
import sys, numpy as np, pandas as pd, json
sys.path.insert(0,ROOT); os.chdir(ROOT)
exec(open('experiments/endpoint/eval_tests2.py').read().split("res={}")[0].replace("D=sys.argv[1]","D=''+os.path.join(ROOT,'scripts','windows','newdata')+''"))
CUT=int(datetime(2026,9,20,tzinfo=timezone.utc).timestamp())
st=store[store.first_seen>=CUT][['url','first_seen']]
nw=pd.read_csv(D+'/openphish_after_oct2.csv'); nw=nw[~nw.url.isin(store_urls)]
op=pd.concat([st,nw]).drop_duplicates('url'); op=op[~op.url.isin(corpus_urls)]
op=op[~pd.Series([reg(u) for u in op.url],index=op.index).isin(train_dom)]
sh=pd.read_csv(D+'/showhn_2026.csv').drop_duplicates('url'); sh=sh[sh.url.str.startswith('http')]
ph_urls=corpus_urls|store_urls; ph_hosts=set(host(u) for u in set(corpus.url[corpus.label==1])|store_urls)
sh=sh[~sh.url.isin(ph_urls)&~pd.Series([host(u) for u in sh.url],index=sh.index).isin(ph_hosts)]
sh=sh[~pd.Series([reg(u) for u in sh.url],index=sh.index).isin(all_dom)]
d=dict(np.load('experiments/endpoint/scores.npz',allow_pickle=True))
out={}
for name,urls in [('OP2m',list(op.url)),('ShowHN',list(sh.url))]:
    u,pP,pE,rep,caut=score(urls)
    pl=np.array([plat(x) for x in u])
    base=(pE>=0.5)&~rep
    v1=base&~(caut&(pE<0.85)); v2=base&~caut
    out[name]={'n':len(u),'dep':100*base.mean(),'caution_medium':100*v1.mean(),'caution_all':100*v2.mean(),
               'plat_n':int(pl.sum()),'plat_dep':100*base[pl].mean(),'plat_c1':100*v1[pl].mean(),'plat_c2':100*v2[pl].mean()}
pE=d['E14_pE']; rep=d['E14_r26']; caut=d['E14_caut']; base=(pE>=0.5)&~rep
out['E14']={'dep':100*base.mean(),'caution_medium':100*(base&~(caut&(pE<0.85))).mean(),'caution_all':100*(base&~caut).mean()}
pE=d['FEED_pE']; rep=d['FEED_r26']; caut=d['FEED_caut']; base=(pE>=0.5)&~rep
out['FEED']={'dep':100*base.mean(),'caution_medium':100*(base&~(caut&(pE<0.85))).mean(),'caution_all':100*(base&~caut).mean()}
print(json.dumps(out,indent=1)); json.dump(out,open('experiments/endpoint/policy_variant.json','w'),indent=1)
