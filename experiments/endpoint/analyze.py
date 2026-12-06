import os
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
import numpy as np, hashlib, json, sys
sys.path.insert(0,ROOT); os.chdir(ROOT)
from phishlens.segmenter import segment
from scipy.stats import binomtest
d=dict(np.load('experiments/endpoint/scores.npz',allow_pickle=True))
HIGH=0.85
def alarm(k,m,rep=None,caut=False,t=0.5):
    p=d[f'{k}_p{m}']; a=p>=t
    if rep: a&=~d[f'{k}_{rep}']
    if caut: a&=~(d[f'{k}_caut']&(p<HIGH))
    return a
def red(k,m,rep=None,t=0.5):
    return alarm(k,m,rep,False,t)&(d[f'{k}_p{m}']>=max(HIGH,t))
def mcn(a,b):
    n01=int((a&~b).sum()); n10=int((~a&b).sum())
    p=binomtest(min(n01,n10),n01+n10,0.5).pvalue if n01+n10 else 1.0
    return n01,n10,p
y3=d['E3_y']
buck=np.array([int(hashlib.md5((r or '').encode()).hexdigest()[:8],16)%10 for r in d['E3_reg']])
val,fin=buck<3,buck>=3
src=d['E3_source']; newleg=np.isin(src,['awesome_links','tranco_home'])
E14set=d['E14_set']; E14grp=d['E14_group']
sites=E14set=='sites'; kz=sites&(E14grp=='kz'); links=~sites
plat=d['E14_plat']
def wil(p,n,z=1.96):
    c=(p+z*z/(2*n))/(1+z*z/n); h=z*np.sqrt(p*(1-p)/n+z*z/(4*n*n))/(1+z*z/n); return 100*(c-h),100*(c+h)
