import { pwaAsset } from './pwa.js';
import { page } from './view.js';
const json=(x,status=200,headers={})=>new Response(JSON.stringify(x),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store',...headers}});
const E=(msg,status=400)=>Object.assign(new Error(msg),{status});
const uid=()=>crypto.randomUUID();
const today=()=>new Intl.DateTimeFormat('en-CA',{timeZone:'America/Sao_Paulo',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date());
const date=v=>{if(typeof v!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(v)||new Date(v+'T00:00:00Z').toISOString().slice(0,10)!==v)throw E('Data inválida');return v};
const str=(v,max=200,required=false)=>{if(typeof v!=='string')v='';v=v.trim();if(v.length>max||required&&!v)throw E('Campo inválido ou obrigatório');return v};
const integer=(v,min=0,max=999999999)=>{if(!Number.isSafeInteger(v)||v<min||v>max)throw E('Valor inválido');return v};
const ps=(db,sql,...a)=>db.prepare(sql).bind(...a);
const all=async(db,sql,...a)=>(await ps(db,sql,...a).all()).results;
const get=(db,sql,...a)=>ps(db,sql,...a).first();
const run=(db,sql,...a)=>ps(db,sql,...a).run();
const enc=new TextEncoder();
const hex=b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join('');
async function hash(s){return hex(await crypto.subtle.digest('SHA-256',enc.encode(s)))}
async function sign(env,s){const key=await crypto.subtle.importKey('raw',enc.encode(env.ADMIN_PASSWORD),{name:'HMAC',hash:'SHA-256'},false,['sign']);return hex(await crypto.subtle.sign('HMAC',key,enc.encode(s)))}
function equal(a,b){if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let x=0;for(let i=0;i<a.length;i++)x|=a.charCodeAt(i)^b.charCodeAt(i);return x===0}
async function authorized(req,env){if(!env.ADMIN_EMAIL||!env.ADMIN_PASSWORD||env.ADMIN_PASSWORD.length<12)return false;const token=req.headers.get('Cookie')?.match(/(?:^|;\s*)marceline=([^;]+)/)?.[1]||'';const parts=token.split('.');return parts.length===3&&Number(parts[0])>Date.now()&&equal(parts[2],await sign(env,parts[0]+'.'+parts[1]+'.'+env.ADMIN_EMAIL))}
function schedule(direction,ref,total,n,first){integer(n,1,36);date(first);if(n>total)throw E('Valor insuficiente para parcelar');const [y,m,d]=first.split('-').map(Number);return Array.from({length:n},(_,i)=>{const month=new Date(Date.UTC(y,m-1+i,1)),day=Math.min(d,new Date(Date.UTC(month.getUTCFullYear(),month.getUTCMonth()+1,0)).getUTCDate());month.setUTCDate(day);return [uid(),direction,direction==='receivable'?ref:null,direction==='payable'?ref:null,i+1,month.toISOString().slice(0,10),Math.floor(total/n)+(i<total%n?1:0)]})}
async function body(req){if(Number(req.headers.get('Content-Length')||0)>700000)throw E('Arquivo ou dados muito grandes',413);try{return await req.json()}catch{throw E('Dados inválidos')}}
async function api(req,env,path){
 const db=env.DB, write=req.method==='POST';
 if(write&&req.headers.get('Origin')!==new URL(req.url).origin)throw E('Origem não autorizada',403);
 if(path==='/api/login'&&write){
   if(!env.ADMIN_EMAIL||!env.ADMIN_PASSWORD||env.ADMIN_PASSWORD.length<12)throw E('Acesso administrativo ainda não configurado',503);
   const b=await body(req);const key=await hash(env.ADMIN_EMAIL+'|'+(req.headers.get('CF-Connecting-IP')||'unknown'));const now=Date.now(),attempt=await get(db,'SELECT * FROM login_attempts WHERE key=?',key);
   if(attempt&&attempt.until>now&&attempt.count>=8)throw E('Muitas tentativas. Tente novamente em 15 minutos.',429);
   const ok=equal(await hash(String(b.password||'').slice(0,300)),await hash(env.ADMIN_PASSWORD))&&equal(await hash(String(b.email||'').trim().toLowerCase()),await hash(env.ADMIN_EMAIL.toLowerCase()));
   if(!ok){await run(db,'INSERT INTO login_attempts(key,count,until) VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET count=CASE WHEN until>? THEN count+1 ELSE 1 END,until=CASE WHEN until>? THEN until ELSE excluded.until END',key,now+900000,now,now);throw E('E-mail ou senha incorretos',401)}
   await run(db,'DELETE FROM login_attempts WHERE key=?',key);const s=(now+43200000)+'.'+uid();return json({ok:true},200,{'Set-Cookie':'marceline='+s+'.'+await sign(env,s+'.'+env.ADMIN_EMAIL)+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=43200'});
 }
 if(path==='/api/logout'&&write)return json({ok:true},200,{'Set-Cookie':'marceline=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0'});
 if(!await authorized(req,env))throw E('Faça login',401);
 if(path==='/api/admin'&&req.method==='GET'){
  const [sales,installments]=await Promise.all([
  all(db,"SELECT s.id,s.date,s.total,c.name client,COALESCE((SELECT group_concat(si.name, ' + ') FROM sale_items si WHERE si.sale_id=s.id),'Produto') product FROM sales s JOIN clients c ON c.id=s.client_id ORDER BY s.date DESC,s.created_at DESC"),
  all(db,"SELECT i.id,i.sale_id,i.number,i.due,i.amount,i.paid,i.paid_at FROM installments i WHERE i.direction='receivable' ORDER BY i.due,i.number")]);
  return json({sales,installments,today:today()});
 }
 if(path==='/api/sales'&&write){
  const b=await body(req),client=str(b.client,120,true),product=str(b.product,180,true),total=integer(b.total,1,999999999),n=integer(b.parts,1,36);
  if(n>total)throw E('Valor insuficiente para parcelar');
  const received=b.received===true,now=today(),id=uid(),cid=uid(),pid=uid();
  if(!Array.isArray(b.dates)||b.dates.length!==n)throw E('Confira as datas das parcelas');
  const dates=b.dates.map(date);
  if(received&&dates[0]>now)throw E('A data do primeiro pagamento não pode estar no futuro');
  const batch=[
   ps(db,'INSERT INTO clients(id,name) VALUES(?,?)',cid,client),
   ps(db,'INSERT INTO products(id,name,price,stock) VALUES(?,?,?,1)',pid,product,total),
   ps(db,"INSERT INTO sales(id,client_id,date,method,total) VALUES(?,?,?,'Parcelado direto',?)",id,cid,now,total),
   ps(db,'INSERT INTO sale_items(id,sale_id,product_id,name,quantity,price,cost) VALUES(?,?,?,?,1,?,0)',uid(),id,pid,product,total)];
  for(let i=0;i<n;i++){
   const iid=uid(),amount=Math.floor(total/n)+(i<total%n?1:0);
   batch.push(ps(db,"INSERT INTO installments(id,direction,sale_id,number,due,amount) VALUES(?,'receivable',?,?,?,?)",iid,id,i+1,dates[i],amount));
   if(i===0&&received)batch.push(ps(db,'INSERT INTO payments(id,installment_id,amount,date) VALUES(?,?,?,?)',uid(),iid,amount,dates[0]));
  }
  await db.batch(batch);return json({ok:true,id});
 }
 if(path==='/api/reschedule'&&write){
  const b=await body(req),id=str(b.installment_id,50,true),due=date(b.due);
  const part=await get(db,"SELECT * FROM installments WHERE id=? AND direction='receivable'",id);
  if(!part)throw E('Parcela não encontrada',404);
  if(part.paid>=part.amount)throw E('Esta parcela já foi recebida',409);
  const result=await run(db,"UPDATE installments SET due=? WHERE id=? AND direction='receivable' AND paid<amount",due,id);
  if(result.meta?.changes===0)throw E('Esta parcela já foi recebida',409);
  return json({ok:true});
 }
 if(path==='/api/payments'&&write){
  const b=await body(req),part=await get(db,"SELECT * FROM installments WHERE id=? AND direction='receivable'",str(b.installment_id,50,true));
  if(!part)throw E('Parcela não encontrada',404);
  const balance=part.amount-part.paid;if(!balance)return json({ok:true});
  await run(db,'INSERT INTO payments(id,installment_id,amount,date) VALUES(?,?,?,?)',uid(),part.id,balance,today());return json({ok:true});
 }
 throw E('Não encontrado',404);
}
export default {async fetch(req,env){try{const path=new URL(req.url).pathname;if(req.method==='GET'){const asset=pwaAsset(path);if(asset)return asset}if(path.startsWith('/api/'))return await api(req,env,path);if(req.method!=='GET')return new Response('Método inválido',{status:405});if(path!=='/'&&path!=='/admin')return new Response('Não encontrado',{status:404});return new Response(page(true),{headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"}})}catch(e){console.error(e.status||500,e.message);return json({error:e.status?e.message:String(e.message).includes('Estoque insuficiente')?'Estoque insuficiente':String(e.message).includes('Valor superior ao saldo')?'Valor superior ao saldo':'Não foi possível concluir. Confira os dados e tente novamente.'},e.status||500)}}};
export {schedule};
