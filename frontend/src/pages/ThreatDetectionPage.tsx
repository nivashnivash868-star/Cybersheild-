import React, {useEffect,useState} from 'react';
import {PhishingPage} from './PhishingPage';
import {FileAnalysisPage} from './FileAnalysisPage';
import {NetworkAnomalyPage} from './NetworkAnomalyPage';
type Tab='phishing'|'url'|'files'|'network';
export const ThreatDetectionPage:React.FC<{initialSubTab?:Tab}>=({initialSubTab='phishing'})=>{
  const [tab,setTab]=useState(initialSubTab);useEffect(()=>setTab(initialSubTab),[initialSubTab]);
  const labels:Record<Tab,string>={phishing:'Phishing analysis',url:'URL scanner',files:'File analysis',network:'Network anomaly'};
  return <div className="space-y-5"><div className="flex flex-wrap gap-2">{(Object.keys(labels) as Tab[]).map(t=><button key={t} onClick={()=>setTab(t)} className={'px-3 py-2 rounded-lg text-xs font-semibold '+(tab===t?'bg-sky-600 text-white':'bg-slate-100 dark:bg-slate-800')}>{labels[t]}</button>)}</div>{tab==='files'?<FileAnalysisPage/>:tab==='network'?<NetworkAnomalyPage/>:<PhishingPage key={tab} initialSubmissionType={tab==='url'?'url':'email'}/>}</div>;
};
