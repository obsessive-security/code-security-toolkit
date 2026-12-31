import os,subprocess,sys
from pathlib import Path
root=Path('workspace/runs/comparison/refresh/sources'); root.mkdir(parents=True,exist_ok=True)
base='workspace/runs/comparison/refresh/baseline.jsonl'; assert Path(base).is_file()
scripts=Path('researches/datasources-comparison')
for name in ('ghsa','osv','sap','cvefixes','morefixes','reposvul'):
 out=root/name;out.mkdir(exist_ok=True);source={'sap':'sap-project-kb'}.get(name,name)
 script=scripts/source/('extract.py' if name=='morefixes' else 'compare.py')
 args={'ghsa':['workspace/runs/comparison/20261230T231929Z/ghsa/source.tar.gz',str(out)],'osv':['workspace/runs/comparison/20261230T231821Z/osv/all.zip',str(out)],'sap':[],'cvefixes':[],'morefixes':['workspace/runs/comparison/20261230T2322Z/morefixes/dump.zip',base,str(out/'matches.csv'),'65'],'reposvul':[]}[name]
 env=os.environ | {'COMPARISON_BASELINE':base,'COMPARISON_OUTPUT':str(out),'PYTHONPATH':'.:workspace/runs/comparison/20261230T231821Z/sap-project-kb/deps'}
 with (out/'counts.json').open('w') as log:subprocess.run([sys.executable,str(script),*args],stdout=log,check=True,env=env)
 print(name,out/'matches.csv',flush=True)
