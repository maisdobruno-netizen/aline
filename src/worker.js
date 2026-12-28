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
const methods=['Pix','Dinheiro','Cartão de crédito','Cartão de débito','Boleto','Parcelado direto','Outro'];
function method(v){if(!methods.includes(v))throw E('Forma de pagamento inválida');return v}
async function body(req){if(Number(req.headers.get('Content-Length')||0)>700000)throw E('Arquivo ou dados muito grandes',413);try{return await req.json()}catch{throw E('Dados inválidos')}}
async function api(req,env,path){
 const db=env.DB, write=req.method==='POST';
 if(write&&req.headers.get('Origin')!==new URL(req.url).origin)throw E('Origem não autorizada',403);
 if(path==='/api/catalog'&&req.method==='GET'){
   const products=await all(db,'SELECT id,name,category,description,price,stock,image FROM products WHERE published=1 AND stock>0 ORDER BY created_at DESC');
   const banners=await all(db,'SELECT b.id,b.title,b.image,p.id product_id,p.name product_name FROM banners b LEFT JOIN products p ON p.id=b.product_id AND p.published=1 AND p.stock>0 WHERE b.active=1 AND (b.product_id IS NULL OR p.id IS NOT NULL) ORDER BY b.position,b.id');
   return json({products,banners,phone:String(env.STORE_PHONE||'').replace(/\D/g,'')});
 }
 if(path.startsWith('/api/photo/')&&req.method==='GET'){
   const id=path.split('/').pop();const ref='/api/photo/'+id;
   if(!await authorized(req,env)&&!await get(db,'SELECT 1 FROM products WHERE image=? AND published=1 AND stock>0 UNION SELECT 1 FROM banners b LEFT JOIN products p ON p.id=b.product_id WHERE b.image=? AND b.active=1 AND (b.product_id IS NULL OR (p.published=1 AND p.stock>0))',ref,ref))throw E('Imagem não encontrada',404);
   const p=await get(db,'SELECT mime,data FROM photos WHERE id=?',id);if(!p)throw E('Imagem não encontrada',404);
   return new Response(Uint8Array.from(p.data),{headers:{'Content-Type':p.mime,'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
 }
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
   const [clients,products,banners,sales,purchases,installments,saleItems,purchaseItems]=await Promise.all([
   all(db,'SELECT * FROM clients ORDER BY name'),all(db,'SELECT * FROM products ORDER BY name'),all(db,'SELECT * FROM banners ORDER BY position,id'),
   all(db,'SELECT s.*,c.name client_name FROM sales s JOIN clients c ON c.id=s.client_id ORDER BY date DESC,created_at DESC'),
   all(db,'SELECT * FROM purchases ORDER BY date DESC,created_at DESC'),
   all(db,"SELECT i.*,c.name client_name,c.phone client_phone,p.supplier FROM installments i LEFT JOIN sales s ON s.id=i.sale_id LEFT JOIN clients c ON c.id=s.client_id LEFT JOIN purchases p ON p.id=i.purchase_id ORDER BY i.due,i.number"),
   all(db,'SELECT * FROM sale_items'),all(db,'SELECT pi.*,p.name FROM purchase_items pi JOIN products p ON p.id=pi.product_id')]);
   return json({clients,products,banners,sales,purchases,installments,saleItems,purchaseItems,today:today()});
 }
 if(!write)throw E('Não encontrado',404); const b=await body(req); const id=b.id?str(b.id,50,true):uid();
 if(path==='/api/clients'){const vals=[str(b.name,120,true),str(b.phone,30),str(b.email,120),str(b.notes,1000)];if(b.id)await run(db,'UPDATE clients SET name=?,phone=?,email=?,notes=? WHERE id=?',...vals,id);else await run(db,'INSERT INTO clients(name,phone,email,notes,id) VALUES(?,?,?,?,?)',...vals,id);}
 else if(path==='/api/photos'){const mime='image/jpeg';if(typeof b.data!=='string'||b.data.length>650000||!/^[A-Za-z0-9+/=]+$/.test(b.data))throw E('Imagem inválida ou grande demais');const bytes=Uint8Array.from(atob(b.data),c=>c.charCodeAt(0));if(bytes[0]!==255||bytes[1]!==216||bytes[2]!==255)throw E('Imagem inválida');await run(db,'INSERT INTO photos(id,mime,data) VALUES(?,?,?)',id,mime,bytes.buffer);return json({image:'/api/photo/'+id})}
 else if(path==='/api/products'){const image=str(b.image,100);if(image&&!/^\/api\/photo\/[a-f0-9-]{36}$/.test(image))throw E('Imagem inválida');const vals=[str(b.name,120,true),str(b.category,90),str(b.description,1500),integer(b.price),integer(b.cost),integer(b.stock,0,100000),b.published?1:0,image];if(b.id)await run(db,'UPDATE products SET name=?,category=?,description=?,price=?,cost=?,stock=?,published=?,image=? WHERE id=?',...vals,id);else await run(db,'INSERT INTO products(name,category,description,price,cost,stock,published,image,id) VALUES(?,?,?,?,?,?,?,?,?)',...vals,id)}
 else if(path==='/api/banners'){const image=str(b.image,100,true);if(!/^\/api\/photo\/[a-f0-9-]{36}$/.test(image))throw E('Imagem inválida');const vals=[str(b.title,120,true),image,b.product_id||null,integer(b.position,0,9999),b.active?1:0];if(b.id)await run(db,'UPDATE banners SET title=?,image=?,product_id=?,position=?,active=? WHERE id=?',...vals,id);else await run(db,'INSERT INTO banners(title,image,product_id,position,active,id) VALUES(?,?,?,?,?,?)',...vals,id)}
 else if(path==='/api/sales'||path==='/api/purchases'){
   const sell=path==='/api/sales',lines=b.items;if(!Array.isArray(lines)||lines.length<1||lines.length>50)throw E('Adicione mercadorias');
   const dateValue=date(b.date),way=method(b.method),notes=str(b.notes,1000),batch=[];let total=0;const items=[];
   for(const item of lines){const p=await get(db,'SELECT * FROM products WHERE id=?',str(item.product_id,50,true));if(!p)throw E('Produto não encontrado');const q=integer(item.quantity,1,100000),price=integer(item.price,0,99999999);total+=price*q;items.push({p,q,price})}
   integer(total,1,999999999);
   if(sell){const client=str(b.client_id,50,true);if(!await get(db,'SELECT 1 FROM clients WHERE id=?',client))throw E('Selecione um cliente');batch.push(ps(db,'INSERT INTO sales(id,client_id,date,method,total,notes) VALUES(?,?,?,?,?,?)',id,client,dateValue,way,total,notes));for(const x of items)batch.push(ps(db,'INSERT INTO sale_items(id,sale_id,product_id,name,quantity,price,cost) VALUES(?,?,?,?,?,?,?)',uid(),id,x.p.id,x.p.name,x.q,x.price,x.p.cost))}
   else{batch.push(ps(db,'INSERT INTO purchases(id,supplier,date,description,total,method,notes) VALUES(?,?,?,?,?,?,?)',id,str(b.supplier,120,true),dateValue,items.map(x=>x.q+' × '+x.p.name).join(', ').slice(0,1500),total,way,notes));for(const x of items)batch.push(ps(db,'INSERT INTO purchase_items(id,purchase_id,product_id,quantity,unit_cost) VALUES(?,?,?,?,?)',uid(),id,x.p.id,x.q,x.price))}
   const rows=schedule(sell?'receivable':'payable',id,total,integer(b.parts,1,36),date(b.first_due));for(const row of rows){batch.push(ps(db,'INSERT INTO installments(id,direction,sale_id,purchase_id,number,due,amount) VALUES(?,?,?,?,?,?,?)',...row));if(b.paid_now&&rows.length===1)batch.push(ps(db,'INSERT INTO payments(id,installment_id,amount,date) VALUES(?,?,?,?)',uid(),row[0],row[6],dateValue))}
   await db.batch(batch);
 }else if(path==='/api/payments'){const part=await get(db,'SELECT * FROM installments WHERE id=?',str(b.installment_id,50,true));if(!part)throw E('Parcela não encontrada',404);const val=integer(b.amount,1,part.amount-part.paid);await run(db,'INSERT INTO payments(id,installment_id,amount,date) VALUES(?,?,?,?)',id,part.id,val,date(b.date))}
 else throw E('Não encontrado',404);return json({ok:true,id});
}
export default {async fetch(req,env){try{const path=new URL(req.url).pathname;if(path.startsWith('/api/'))return await api(req,env,path);if(req.method!=='GET')return new Response('Método inválido',{status:405});if(path!=='/'&&path!=='/admin')return new Response('Não encontrado',{status:404});return new Response(page(path==='/admin'),{headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"}})}catch(e){console.error(e.status||500,e.message);return json({error:e.status?e.message:String(e.message).includes('Estoque insuficiente')?'Estoque insuficiente':String(e.message).includes('Valor superior ao saldo')?'Valor superior ao saldo':'Não foi possível concluir. Confira os dados e tente novamente.'},e.status||500)}}};
export {schedule};
