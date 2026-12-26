(function(root,factory){const e=factory();if(typeof module==='object'&&module.exports)module.exports=e;else root.Radar=e;})(globalThis,function(){
'use strict';
const CATALOG=[
['Initial Access',[['T1566','Phishing'],['T1190','Exploit Public-Facing Application'],['T1078','Valid Accounts'],['T1133','External Remote Services']]],
['Execution',[['T1059','Command and Scripting Interpreter'],['T1204','User Execution'],['T1047','Windows Management Instrumentation'],['T1053','Scheduled Task/Job']]],
['Persistence',[['T1136','Create Account'],['T1547','Boot or Logon Autostart Execution'],['T1543','Create or Modify System Process'],['T1505','Server Software Component']]],
['Privilege Escalation',[['T1068','Exploitation for Privilege Escalation'],['T1548','Abuse Elevation Control Mechanism'],['T1134','Access Token Manipulation'],['T1098','Account Manipulation']]],
['Defense Evasion',[['T1070','Indicator Removal'],['T1562','Impair Defenses'],['T1036','Masquerading'],['T1027','Obfuscated Files or Information']]],
['Credential Access',[['T1110','Brute Force'],['T1003','OS Credential Dumping'],['T1555','Credentials from Password Stores'],['T1558','Steal or Forge Kerberos Tickets']]],
['Discovery',[['T1087','Account Discovery'],['T1018','Remote System Discovery'],['T1082','System Information Discovery'],['T1046','Network Service Discovery']]],
['Lateral Movement',[['T1021','Remote Services'],['T1570','Lateral Tool Transfer'],['T1210','Exploitation of Remote Services'],['T1534','Internal Spearphishing']]],
['Collection',[['T1005','Data from Local System'],['T1114','Email Collection'],['T1560','Archive Collected Data'],['T1115','Clipboard Data']]],
['Command & Control',[['T1071','Application Layer Protocol'],['T1105','Ingress Tool Transfer'],['T1572','Protocol Tunneling'],['T1095','Non-Application Layer Protocol']]],
['Exfiltration',[['T1041','Exfiltration Over C2 Channel'],['T1567','Exfiltration Over Web Service'],['T1020','Automated Exfiltration'],['T1030','Data Transfer Size Limits']]],
['Impact',[['T1486','Data Encrypted for Impact'],['T1490','Inhibit System Recovery'],['T1489','Service Stop'],['T1498','Network Denial of Service']]]
].map(([tactic,techniques])=>({tactic,techniques:techniques.map(([id,name])=>({id,name,tactic}))}));
const techniques=CATALOG.flatMap(x=>x.techniques);
const known=new Set(techniques.map(t=>t.id));
const sourceSeed=[
['Windows Security','Healthy',99,0.8,'Authentication / endpoint'],
['Active Directory','Healthy',98,1.4,'Identity events'],
['Sysmon','Healthy',96,2.1,'Endpoint process telemetry'],
['PowerShell','Degraded',68,12.2,'Script block logging'],
['Firewall','Healthy',99,0.6,'Network edge'],
['DNS','Missing',0,null,'DNS query visibility'],
['Exchange','Healthy',95,3.2,'Mail activity'],
['EDR','Healthy',97,1.8,'Endpoint alerts'],
['VPN','Degraded',75,8.7,'Remote access'],
['Cloud Audit','Missing',0,null,'Cloud identity'],
['Proxy','Healthy',94,4.4,'Web activity']
].map(([name,status,fieldCoverage,delay,scope])=>({name,status,fieldCoverage,delay,scope}));
const demoSeed=[
['Suspicious inbound attachment','T1566','Exchange','enabled','yes','yes','high'],
['Unusual VPN authentication','T1078','VPN','enabled','yes','yes','high'],
['Public application exploitation signals','T1190','Firewall','enabled','yes','no','critical'],
['Remote access from new geography','T1133','VPN','enabled','no','no','medium'],
['Encoded PowerShell command','T1059.001','PowerShell','enabled','yes','yes','high'],
['Suspicious command shell execution','T1059.003','Sysmon','enabled','yes','yes','high'],
['Unexpected WMI process','T1047','Sysmon','enabled','yes','yes','high'],
['Scheduled task creation','T1053.005','Windows Security','enabled','yes','yes','medium'],
['New local account','T1136.001','Windows Security','enabled','yes','yes','high'],
['Suspicious registry run key','T1547.001','Sysmon','enabled','yes','yes','high'],
['Unexpected Windows service','T1543.003','Windows Security','enabled','yes','yes','high'],
['Web shell indicators','T1505.003','EDR','disabled','yes','no','critical'],
['Suspicious UAC bypass','T1548.002','EDR','enabled','yes','no','high'],
['Privilege-related token anomaly','T1134','EDR','enabled','yes','yes','high'],
['Privileged group membership change','T1098','Active Directory','enabled','yes','yes','high'],
['Security event log cleared','T1070.001','Windows Security','enabled','yes','yes','high'],
['Defender tampering','T1562.001','EDR','enabled','yes','yes','critical'],
['Suspicious renamed binary','T1036','Sysmon','enabled','no','no','medium'],
['Multiple failed logins followed by success','T1110.001','Active Directory','enabled','yes','yes','high'],
['Password spraying signals','T1110.003','Active Directory','enabled','yes','yes','high'],
['Credential access process alert','T1003','EDR','enabled','yes','no','critical'],
['Kerberos ticket anomalies','T1558','Active Directory','enabled','yes','no','high'],
['Unusual account enumeration','T1087','Sysmon','enabled','yes','yes','medium'],
['Network discovery burst','T1018','Firewall','enabled','yes','yes','medium'],
['Host reconnaissance','T1082','Sysmon','enabled','yes','yes','low'],
['Network scanning spike','T1046','Firewall','enabled','yes','yes','medium'],
['Remote desktop from unusual source','T1021.001','Windows Security','enabled','yes','yes','high'],
['Unexpected SMB access','T1021.002','Windows Security','enabled','yes','yes','high'],
['Lateral file transfer','T1570','EDR','disabled','yes','no','high'],
['Suspicious local file access','T1005','EDR','enabled','no','no','medium'],
['Unusual mailbox collection','T1114','Exchange','enabled','yes','yes','high'],
['Large archive creation','T1560','Sysmon','enabled','yes','yes','medium'],
['DNS beaconing anomalies','T1071.004','DNS','enabled','yes','no','critical'],
['Suspicious HTTP callback','T1071.001','Proxy','enabled','yes','yes','high'],
['Unusual inbound executable download','T1105','Proxy','enabled','yes','yes','high'],
['Potential network tunnel','T1572','DNS','enabled','no','no','high'],
['Unexpected outbound bulk transfer','T1041','Firewall','enabled','yes','no','high'],
['Cloud service upload anomaly','T1567','Cloud Audit','enabled','no','no','high'],
['Mass file modification','T1486','EDR','enabled','yes','yes','critical'],
['Recovery configuration changes','T1490','Windows Security','enabled','yes','yes','critical'],
['Unusual service stop','T1489','Windows Security','enabled','yes','yes','high']
].map(([name,mitre,source,status,fields,tested,severity],i)=>({id:'DET-'+String(i+1).padStart(3,'0'),name,mitre,source,status,fields,tested,severity}));
const parent=id=>String(id||'').trim().toUpperCase().split('.')[0];
const key=s=>String(s||'').trim().toLowerCase();
function ruleState(r,sources){
 if(key(r.status)!=='enabled')return 'disabled';
 const src=sources.find(x=>key(x.name)===key(r.source));
 if(!src||src.status!=='Healthy')return 'telemetry';
 if(key(r.fields)!=='yes')return 'fields';
 if(key(r.tested)!=='yes')return 'untested';
 return 'validated';
}
function compute(rules,sources){
 const rows=techniques.map(t=>{
  let mapped=rules.filter(r=>parent(r.mitre)===t.id);
  let enabled=mapped.filter(r=>key(r.status)==='enabled');
  let validated=enabled.filter(r=>ruleState(r,sources)==='validated');
  return {...t,mapped,enabled,validated,state:validated.length?'validated':enabled.length?'partial':mapped.length?'disabled':'gap'};
 });
 let states=Object.fromEntries(['validated','partial','disabled','gap'].map(s=>[s,rows.filter(r=>r.state===s).length]));
 let grouped=CATALOG.map(x=>({tactic:x.tactic,rows:rows.filter(r=>r.tactic===x.tactic)}));
 let gaps=rows.filter(r=>r.state!=='validated').sort((a,b)=>priority(b)-priority(a)||a.id.localeCompare(b.id));
 return {rows,states,grouped,gaps,total:rows.length,enabled:rules.filter(r=>r.status==='enabled').length,
 validatedRules:rules.filter(r=>ruleState(r,sources)==='validated').length,
 unmapped:rules.filter(r=>!known.has(parent(r.mitre))).length,
 healthySources:sources.filter(s=>s.status==='Healthy').length,
 sourceTotal:sources.length,
 coverage:Math.round(states.validated/rows.length*100),
 configured:Math.round((rows.length-states.gap)/rows.length*100)};
}
function priority(t){let critical=['Credential Access','Initial Access','Impact','Exfiltration','Defense Evasion'].includes(t.tactic);return (critical?4:0)+(t.state==='gap'?3:t.state==='disabled'?2:1);}
function recommendation(t,sources){if(t.state==='gap')return 'Design a scoped detection, identify required telemetry, and record a positive/negative test.';if(t.state==='disabled')return 'Review the disabled rules, ownership and false positives before enabling.';let blockers=[...new Set(t.enabled.map(r=>ruleState(r,sources)))];return blockers.includes('telemetry')?'Verify source health and collection scope, then retest the detection.':blockers.includes('fields')?'Validate required field extraction and normalization, then retest.':'Run an authorized positive/negative test and record evidence.';}
function parseCSV(text){
 let out=[],row=[],field='',quoted=false;
 text=String(text).replace(/^\uFEFF/,'');for(let i=0;i<text.length;i++){let c=text[i];if(quoted){if(c==='"'){if(text[i+1]==='"'){field+='"';i++;}else quoted=false;}else field+=c;}else if(c==='"'&&field===''){quoted=true;}else if(c===','){row.push(field);field='';}else if(c==='\n'||c==='\r'){if(c==='\r'&&text[i+1]==='\n')i++;row.push(field);if(row.some(x=>x.trim()))out.push(row);row=[];field='';}else field+=c;}
 if(quoted)throw Error('Unclosed quoted CSV field.');row.push(field);if(row.some(x=>x.trim()))out.push(row);return out;
}
function importRules(text){
 const csv=parseCSV(text);if(csv.length<2)throw Error('CSV must include a header and at least one rule.');
 const headers=csv.shift().map(x=>key(x).replace(/[ -]/g,'_'));
 for(const h of ['name','mitre','source','status','fields','tested','severity'])if(!headers.includes(h))throw Error('Missing column: '+h);
 if(csv.length>1500)throw Error('Maximum 1,500 rules in the demo.');
 return csv.map((cells,i)=>{let o=Object.fromEntries(headers.map((h,j)=>[h,(cells[j]||'').trim()]));if(!o.name||!o.source||!o.mitre)throw Error('Row '+(i+2)+': name, source and MITRE ID are required.');if(!/^T\d{4}(\.\d{3})?$/i.test(o.mitre))throw Error('Row '+(i+2)+': invalid MITRE ID.');if(!['enabled','disabled'].includes(key(o.status))||!['yes','no','unknown'].includes(key(o.fields))||!['yes','no','unknown'].includes(key(o.tested))||!['critical','high','medium','low'].includes(key(o.severity)))throw Error('Row '+(i+2)+': invalid status, fields, tested or severity.');return {id:'IMP-'+String(i+1).padStart(3,'0'),name:o.name.slice(0,160),mitre:o.mitre.toUpperCase(),source:o.source.slice(0,100),status:key(o.status),fields:key(o.fields),tested:key(o.tested),severity:key(o.severity)};});
}
function safeCell(s){s=String(s??'');if(/^[\s]*[=+@-]/.test(s))s="'"+s;return '"'+s.replace(/"/g,'""')+'"';}
function exportRules(rules){return ['name,mitre,source,status,fields,tested,severity',...rules.map(r=>['name','mitre','source','status','fields','tested','severity'].map(k=>safeCell(r[k])).join(','))].join('\n');}
return {CATALOG,techniques,demoSeed,sourceSeed,parent,ruleState,compute,recommendation,parseCSV,importRules,exportRules};
});
