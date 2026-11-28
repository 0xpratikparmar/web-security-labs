import { lookup } from 'node:dns/promises';
import { request } from 'node:https';
import { scope,publicIPv4,report } from './assessment.mjs';
export async function assess(input){
 const meta=scope(input),u=new URL(meta.target);
 const ips=await Promise.race([lookup(u.hostname,{family:4,all:true}),new Promise((_,reject)=>{const timer=setTimeout(()=>reject(Error('DNS timeout')),5000);timer.unref();})]);
 if(!ips.length||ips.some(x=>!publicIPv4(x.address)))throw Error('Public IPv4 DNS results only');
 const ip=ips[0].address;
 if(Date.parse(meta.expires)<=Date.now())throw Error('Scope expired');
 return new Promise((resolve,reject)=>{
  let timer;
  const req=request({hostname:u.hostname,port:443,path:u.pathname,method:'HEAD',servername:u.hostname,agent:false,family:4,lookup:(_host,options,cb)=>options.all?cb(null,[{address:ip,family:4}]):cb(null,ip,4),rejectUnauthorized:true,headers:{'User-Agent':'ScopeGuard-Authorized-Header-Audit/1.0','Accept':'*/*'},maxHeaderSize:16384},res=>{
    const tls={protocol:res.socket.getProtocol(),certificateVerified:res.socket.authorized};
    const result=report(meta,res.headers,res.statusCode,tls);clearTimeout(timer);res.destroy();resolve(result);
  });
  timer=setTimeout(()=>req.destroy(Error('Request timeout')),10000);
  req.on('error',e=>{clearTimeout(timer);reject(e);});req.end();
 });
}
