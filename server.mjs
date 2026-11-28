import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {demo} from './src/assessment.mjs';
import {assess} from './src/probe.mjs';
const assets={'/':['index.html','text/html'],'/app.mjs':['app.mjs','text/javascript'],'/style.css':['style.css','text/css']};
export function makeServer({probe=assess,origin='http://127.0.0.1:8787'}={}){
 let busy=false,last=0;
 return createServer(async(req,res)=>{
  res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'");
  res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Cache-Control','no-store');res.setHeader('Referrer-Policy','no-referrer');
  const send=(code,v)=>{res.writeHead(code,{'Content-Type':'application/json'});res.end(JSON.stringify(v));};
  try{
    if(req.headers.host!==new URL(origin).host)return send(403,{error:'Invalid host'});
    if(req.method==='GET'&&Object.hasOwn(assets,req.url)){const [file,mime]=assets[req.url];const bytes=await readFile(new URL(file,import.meta.url));res.writeHead(200,{'Content-Type':mime+'; charset=utf-8'});return res.end(bytes);}
    if(req.method==='GET'&&req.url==='/api/demo')return send(200,demo());
    if(req.method!=='POST'||req.url!=='/api/assess')return send(404,{error:'Not found'});
    if(req.headers.origin!==origin||!/^application\/json(?:;|$)/i.test(req.headers['content-type']||''))return send(403,{error:'Same-origin JSON only'});
    if(busy||Date.now()-last<30000)return send(429,{error:'One assessment every 30 seconds'});
    busy=true;last=Date.now();
    try{
      let size=0,parts=[];for await(const c of req){size+=c.length;if(size>8192){req.destroy();return;}parts.push(c);}
      let data;try{data=JSON.parse(Buffer.concat(parts));}catch{return send(400,{error:'Invalid JSON'});}
      return send(200,await probe(data));
    }catch(e){return send(400,{error:String(e.message).slice(0,200)});}finally{busy=false;}
  }catch{return send(500,{error:'Server error'});}
 });
}
if(process.argv[1]&&new URL('file://'+process.argv[1]).pathname===new URL(import.meta.url).pathname){makeServer().listen(8787,'127.0.0.1',()=>console.log('ScopeGuard: http://127.0.0.1:8787'));}
