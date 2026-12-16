// Collect browser failures without dumping application values or credentials.
// Expected HTTP denials in negative API tests are not JavaScript failures.
export async function monitorBrowser(cdp){
 const failures=new Set();
 const allowed=new Set(['Log.entryAdded','Runtime.exceptionThrown','Runtime.consoleAPICalled','Audits.issueAdded']);
 function record(m){
  if(!allowed.has(m.method))return;
  const p=m.params;
  if(m.method==='Audits.issueAdded'&&p.issue.code==='ContentSecurityPolicyIssue'){
   failures.add('CSP: '+(p.issue.details.contentSecurityPolicyIssueDetails?.violatedDirective||'unknown directive'));
  }else if(m.method==='Log.entryAdded'&&p.entry.level==='error'&&['security','javascript','violation','intervention'].includes(p.entry.source)){
   failures.add('Browser log error: '+p.entry.source);
  }else if(m.method==='Runtime.exceptionThrown'){
   failures.add('Uncaught JavaScript exception');
  }else if(m.method==='Runtime.consoleAPICalled'&&p.type==='error'){
   failures.add('JavaScript console.error');
  }
 }
 async function enable(){await cdp('Runtime.enable');await cdp('Log.enable');await cdp('Audits.enable')}
 function verify(){if(failures.size)throw Error([...failures].join('; '));console.log('PASS no CSP violations, uncaught exceptions or unexpected console errors')}
 return {record,enable,verify};
}
