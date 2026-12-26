'use strict';
// Audit-32 integration tests: temp data dir, real HTTP.
const fs=require('fs'),os=require('os'),path=require('path'),{spawn}=require('child_process');
const dataDir=fs.mkdtempSync(path.join(os.tmpdir(),'tendril-audit32-'));
const PORT=18743, base=`http://127.0.0.1:${PORT}`; let failures=0;
const check=(n,c,x='')=>{console.log((c?'PASS ':'FAIL ')+n+(x?' '+x:'')); if(!c)failures++;};
async function api(method,p,body,bot='ai',headers={}){
  const r=await fetch(base+p,{method,headers:{'Content-Type':'application/json',Authorization:'Bearer test-'+bot,...headers},body:body?JSON.stringify(body):undefined});
  let json=null; try{json=await r.json();}catch{}
  return {status:r.status,json,headers:r.headers};
}
async function main(){
  process.env.TENDRIL_DATA=dataDir;
  const store=require('../server/store'); store.load();
  for(const b of store.db.bots) if(['ai','wanqing','emroy'].includes(b.id)) b.token_hash=store.hashToken('test-'+b.id);
  store.save();
  const server=spawn(process.execPath,[path.join(__dirname,'..','server','index.js')],{env:{...process.env,TENDRIL_DATA:dataDir,PORT:String(PORT),HOST:'127.0.0.1',TENDRIL_NO_BACKUP:'1'},stdio:['ignore','pipe','pipe']});
  try{
    for(let i=0;i<50;i++){try{const r=await fetch(base+'/api/health');if(r.ok)break;}catch{} await new Promise(r=>setTimeout(r,200));}
    let r=await api('GET','/api/customer'); check('customer default shape',r.status===200&&!!r.json.data.name&&!r.json.meta);
    check('security headers',r.headers.get('x-content-type-options')==='nosniff'&&!!r.headers.get('x-request-id'));
    r=await api('GET','/api/projects'); check('projects default no meta',r.status===200&&Array.isArray(r.json.data)&&!r.json.meta&&r.json.data[0].message_count===0);
    r=await api('GET','/api/projects?limit=2&offset=1'); check('projects pagination opt-in',r.json.data.length===2&&r.json.meta.total>=5&&r.json.meta.offset===1);
    for(let i=0;i<3;i++) await api('POST','/api/projects/general/messages',{body:'audit32 msg '+i+' @wanqing'});
    r=await api('GET','/api/projects/general/messages'); check('messages default all',r.json.data.length===3&&!r.json.meta);
    r=await api('GET','/api/projects/general/messages?limit=2'); check('messages paginated',r.json.data.length===2&&r.json.meta.total===3);
    r=await api('GET','/api/inbox?since=0',null,'wanqing'); check('inbox meta preserved',r.json.meta.seq>=3&&r.json.meta.unread===3);
    const h={'Idempotency-Key':'k1'};
    const a=await api('POST','/api/projects/general/messages',{body:'idem once'},'ai',h);
    const b=await api('POST','/api/projects/general/messages',{body:'idem once'},'ai',h);
    r=await api('GET','/api/projects/general/messages');
    check('idempotency replay no duplicate',a.json.data.seq===b.json.data.seq&&r.json.data.filter(m=>m.body==='idem once').length===1);
    // compression: big customer notes then accept-encoding br (fetch decompresses; check header via raw http)
    await api('PATCH','/api/customer',{notes:'x'.repeat(5000)});
    const raw=await new Promise((resolve,reject)=>{require('http').get({host:'127.0.0.1',port:PORT,path:'/api/customer',headers:{Authorization:'Bearer test-ai','Accept-Encoding':'br'}},res=>{const chunks=[];res.on('data',c=>chunks.push(c));res.on('end',()=>resolve({headers:res.headers,body:Buffer.concat(chunks)}));}).on('error',reject);});
    check('brotli json',raw.headers['content-encoding']==='br'&&JSON.parse(require('zlib').brotliDecompressSync(raw.body)).data.notes.length===5000);
    r=await api('GET','/api/metrics',null,'emroy'); check('metrics owner p95',r.status===200&&r.json.data.p95_ms!==null);
    r=await api('GET','/api/metrics',null,'ai'); check('metrics forbidden agent',r.status===403);
    r=await api('GET','/api/projects/nope/messages'); check('404 preserved',r.status===404);
    const bad=await fetch(base+'/api/projects/general/messages',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer test-ai'},body:'{bad'});
    check('invalid json 422',bad.status===422);
    // rate limit far above bot traffic: 200 rapid polls all pass
    let ok=0; for(let i=0;i<200;i++){const rr=await api('GET','/api/me'); if(rr.status===200)ok++;}
    check('200 rapid polls no 429',ok===200);
  } finally { server.kill(); fs.rmSync(dataDir,{recursive:true,force:true}); }
  console.log(failures?`\n${failures} FAILURE(S)`:'\nALL PASS'); process.exit(failures?1:0);
}
main().catch(e=>{console.error(e);process.exit(1);});
