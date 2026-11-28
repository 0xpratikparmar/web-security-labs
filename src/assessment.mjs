import { isIP } from 'node:net';
export function scope(input,now=Date.now()){
 if(!input||input.authorized!==true)throw Error('Confirm explicit permission for automated header checks');
 const program=String(input.program||'').trim(),policy=String(input.policy||'').trim();
 if(!program||program.length>200||!policy||policy.length>300)throw Error('Provide program and scope/policy reference');
 let url;try{url=new URL(input.target);}catch{throw Error('Enter a valid HTTPS URL');}
 if(url.protocol!=='https:'||url.port||url.username||url.password||url.hash||url.search||isIP(url.hostname)||!url.hostname.includes('.')||!/[a-z]$/i.test(url.hostname)||url.href.length>2048)throw Error('Use an exact public HTTPS hostname and path, without query, credentials or fragment');
 const expires=Date.parse(input.expires);if(!Number.isFinite(expires)||expires<=now||expires>now+31*86400000)throw Error('Scope expiry must be within the next 31 days');
 return {target:url.href,program,policy,expires:new Date(expires).toISOString()};
}
export function publicIPv4(ip){
 if(isIP(ip)!==4)return false;
 const [a,b,c]=ip.split('.').map(Number);
 return !(a===0||a===10||a===127||a>=224||(a===100&&b>=64&&b<=127)||(a===169&&b===254)||(a===172&&b>=16&&b<=31)||(a===192&&(b===0||b===168||b===88||(b===31&&c===196)||(b===52&&c===193)||(b===175&&c===48)))||(a===198&&(b===18||b===19||(b===51&&c===100)))||(a===203&&b===0&&c===113));
}
export function inspect(headers,status){
 const h=Object.fromEntries(Object.entries(headers||{}).map(([k,v])=>[k.toLowerCase(),Array.isArray(v)?v.join(', '):String(v)]));
 const findings=[];const add=(id,title,evidence,recommendation)=>findings.push({id,title,severity:'informational',status:'configuration observation — manual review required',evidence,recommendation});
 if(!h['strict-transport-security'])add('HSTS','HSTS not observed','Strict-Transport-Security absent','Consider HSTS after confirming HTTPS readiness and deployment scope.');
 else if(!/\bmax-age\s*=\s*[1-9]\d*/i.test(h['strict-transport-security']))add('HSTS','HSTS policy needs review','No positive max-age observed','Validate HSTS configuration.');
 if(!h['content-security-policy'])add('CSP','Enforced CSP not observed','Content-Security-Policy absent','Consider a restrictive policy for HTML pages; APIs may not need one.');
 if(!h['x-content-type-options']||h['x-content-type-options'].toLowerCase().trim()!=='nosniff')add('MIME','MIME sniffing protection not observed','nosniff not observed','Consider X-Content-Type-Options: nosniff.');
 if(!h['referrer-policy'])add('REF','Explicit referrer policy not observed','Referrer-Policy absent','Review appropriate referrer policy for the application.');
 if(!h['x-frame-options']&&!/\bframe-ancestors\b/i.test(h['content-security-policy']||''))add('FRAME','Framing policy not observed','No X-Frame-Options or CSP frame-ancestors','Review whether HTML pages need framing restrictions.');
 if(h['access-control-allow-origin']==='*')add('CORS','Wildcard CORS observed','Access-Control-Allow-Origin: *','Review intended public access. Wildcard alone is not a vulnerability.');
 if(status>=300&&status<400)add('REDIRECT','Redirect not followed','HTTP '+status,'Review the destination against program scope manually.');
 if(status>=400)add('STATUS','Non-success response','HTTP '+status,'Header observations may not represent the normal application response.');
 return findings;
}
export function report(meta,headers,status,tls=null){
 return {schema:'1.0',assessment:meta,observedAt:new Date().toISOString(),statusCode:status,tls,findings:inspect(headers,status),limitations:['One HTTPS HEAD response only; no redirects, crawling, payloads, authentication or exploitation.','Missing headers are context-dependent, not confirmed vulnerabilities.','No claims about SQL injection, XSS, IDOR, SSRF or other untested vulnerabilities.','Program scope and permission are supplied by the operator, not independently verified.']};
}
export const demo=()=>report({target:'https://training.example.test/',program:'Local synthetic lab',policy:'Offline demonstration'}, {'content-type':'text/html','access-control-allow-origin':'*'},200,null);
