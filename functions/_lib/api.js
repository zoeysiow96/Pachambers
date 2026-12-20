// Secure client portal API. Every data query is scoped in SQL by the caller's role and ownership.
const IDLE=20*60e3,MAXAGE=8*36e5,COOKIE='__Host-sid',UUID=/^[0-9a-f-]{36}$/;
const TYPES=['Civil Litigation','Commercial Litigation','Arbitration','Family Law','Property Conveyancing','Corporate','Corporate Advisory','Debt Recovery','Insolvency','Other Legal Matters'];
const CATS=['Court documents','Pleadings','Affidavits','Written submissions','Orders and judgments','Contracts and agreements','Correspondence','Legal opinions','Invoices and receipts'];
const STAGES=['Matter opened','Documents received','Legal research and preparation','Court proceedings commenced','Pleadings completed','Case management','Trial / Hearing','Judgment / Award','Post-judgment proceedings','Matter concluded'];
const enc=new TextEncoder(),now=()=>Date.now(),id=()=>crypto.randomUUID();
const b64=u=>btoa(String.fromCharCode(...u)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const unb64=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const eq=(a,b)=>{if(a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0};
async function pbk(pw,salt,it){const k=await crypto.subtle.importKey('raw',enc.encode(pw),'PBKDF2',false,['deriveBits']);return b64(new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt,iterations:it},k,256)))}
export async function hashPassword(pw){const s=crypto.getRandomValues(new Uint8Array(16));return `pbkdf2$100000$${b64(s)}$${await pbk(pw,s,100000)}`}
async function verify(pw,st){const [,it,s,h]=st.split('$');return eq(await pbk(pw,unb64(s),+it),h)}
const sha=async s=>b64(new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(s))));
const J=(d,s=200,h={})=>new Response(JSON.stringify(d),{status:s,headers:{'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff',...h}});
const E=(s,m)=>J({error:m},s);
const S=(v,max)=>typeof v==='string'&&v.trim()&&v.length<=max?v.trim():null;
const ipOf=r=>r.headers.get('cf-connecting-ip')||'unknown';
const pub=u=>({name:u.name,role:u.role,email:u.role==='client'?u.contact_email:u.email,login_id:u.login_id,client_ref:u.client_ref,must_change_password:!!u.must_change_password});
const body=async r=>{try{const b=await r.json();return b&&typeof b==='object'?b:{}}catch{return{}}};
const aud=(env,uid,action,target,ip)=>env.DB.prepare('INSERT INTO audit_log(at,user_id,action,target,ip) VALUES(?,?,?,?,?)').bind(now(),uid,action,target,ip).run();
const scope=u=>u.role==='super_admin'||u.role==='staff'?['1=1',[]]:u.role==='lawyer'?['c.lawyer_id=?',[u.id]]:u.role==='client'?['EXISTS(SELECT 1 FROM case_clients cc WHERE cc.case_id=c.id AND cc.client_id=?)',[u.id]]:['0=1',[]];
const q=(env,sql,...x)=>env.DB.prepare(sql).bind(...x).all().then(r=>r.results);
let DUMMY;
export async function handle(req,env){
 try{
  const url=new URL(req.url),p=url.pathname.replace(/^\/api\/?/,'').split('/').filter(Boolean),m=req.method;
  if(m!=='GET'){const o=req.headers.get('origin');if(req.headers.get('x-requested-with')!=='portal'||(o&&o!==url.origin))return E(403,'Forbidden')}
  if(m==='POST'&&p[0]==='admin'&&p[1]==='login')return await login(req,env,'admin');
  if(m==='POST'&&p[0]==='client'&&p[1]==='login')return await login(req,env,'client');
  const u=await session(req,env);if(!u)return E(401,'Authentication required');
  if(m==='POST'&&p[0]==='logout'){await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(u.th).run();await aud(env,u.id,'logout',null,ipOf(req));return J({ok:true},200,{'set-cookie':`${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`})}
  if(m==='GET'&&p[0]==='me')return J({user:pub(u)});
  if(m==='GET'&&p[0]==='profile'){
   if(u.role!=='client')return E(403,'Forbidden');
   return J({profile:{name:u.name,login_id:u.login_id,client_ref:u.client_ref,client_type:u.client_type,contact_email:u.contact_email,phone:u.phone,registration_no:u.registration_no,contact_person:u.contact_person,correspondence_address:u.correspondence_address}});
  }
  if(m==='POST'&&p[0]==='password')return await changePassword(req,env,u);
  if(u.must_change_password)return E(403,'Change your temporary password to continue');
  if(m==='GET'&&p[0]==='dashboard')return await dash(env,u);
  if(m==='GET'&&p[0]==='cases'&&p[1])return await caseDetail(env,u,p[1]);
  if(m==='GET'&&p[0]==='documents'&&p[1])return await docGet(req,env,u,p[1],url);
  if(m==='POST'&&p[0]==='notifications'&&p[1]==='read'){await env.DB.prepare('UPDATE notifications SET read=1 WHERE user_id=?').bind(u.id).run();return J({ok:true})}
  if(p[0]==='admin'){if(!['super_admin','lawyer','staff'].includes(u.role))return E(403,'Forbidden');return await admin(req,env,u,p,m)}
  return E(404,'Not found');
 }catch(e){console.error('portal error',e&&e.message);return E(500,'Server error')}
}
async function login(req,env,mode){
 const b=await body(req),identifier=S(b.identifier||b.email,254)?.toLowerCase(),pw=typeof b.password==='string'&&b.password&&b.password.length<=200?b.password:null,ip=ipOf(req),t=now(),win=t-15*60e3;
 if(!identifier||!pw)return E(400,'Login ID and password required');
 const cnt=async(col,v)=>(await env.DB.prepare(`SELECT COUNT(*) n FROM login_attempts WHERE ok=0 AND at>? AND ${col}=?`).bind(win,v).first()).n;
 if(await cnt('email',identifier)>=5||await cnt('ip',ip)>=20){await aud(env,null,'login_locked',identifier,ip);return E(429,'Too many attempts. Try again later.')}
 const u=await env.DB.prepare('SELECT * FROM users WHERE lower(email)=? OR lower(login_id)=?').bind(identifier,identifier).first();
 DUMMY??=await hashPassword('dummy-password');
 const roleOk=!!u&&(mode==='client'?u.role==='client':['super_admin','lawyer','staff'].includes(u.role));
 const temporaryPasswordValid=!!u&&(!u.must_change_password||!!u.password_expires_at&&u.password_expires_at>t);
 const ok=(await verify(pw,u?u.password_hash:DUMMY))&&roleOk&&temporaryPasswordValid&&u.active===1;
 await env.DB.prepare('INSERT INTO login_attempts(email,ip,ok,at) VALUES(?,?,?,?)').bind(identifier,ip,ok?1:0,t).run();
 if(!ok){await aud(env,u?u.id:null,'login_failed',identifier,ip);return E(401,'Invalid login ID or password')}
 const tok=b64(crypto.getRandomValues(new Uint8Array(32)));
 await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,created,last_seen) VALUES(?,?,?,?)').bind(await sha(tok),u.id,t,t).run();
 await env.DB.prepare('DELETE FROM sessions WHERE created<?').bind(t-MAXAGE).run();
 await aud(env,u.id,'login',null,ip);
 return J({user:pub(u)},200,{'set-cookie':`${COOKIE}=${tok}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${MAXAGE/1000}`});
}
async function changePassword(req,env,u){
 const b=await body(req),current=typeof b.current_password==='string'?b.current_password:'',next=typeof b.new_password==='string'?b.new_password:'';
 if(next.length<12||next.length>200||next===current)return E(400,'New password must be at least 12 characters and different from the current password');
 if(!await verify(current,u.password_hash))return E(401,'Current password is incorrect');
 await env.DB.prepare('UPDATE users SET password_hash=?,must_change_password=0,password_expires_at=NULL WHERE id=?').bind(await hashPassword(next),u.id).run();
 await aud(env,u.id,'password_change',u.id,ipOf(req));return J({ok:true});
}
async function session(req,env){
 const m=/(?:^|;\s*)__Host-sid=([\w-]+)/.exec(req.headers.get('cookie')||'');if(!m)return null;
 const th=await sha(m[1]),t=now(),r=await env.DB.prepare('SELECT u.*,s.last_seen,s.created FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?').bind(th).first();
 if(!r||!r.active||t-r.last_seen>IDLE||t-r.created>MAXAGE){if(r)await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(th).run();return null}
 await env.DB.prepare('UPDATE sessions SET last_seen=? WHERE token_hash=?').bind(t,th).run();r.th=th;return r;
}
async function getCase(env,u,cid){
 if(!UUID.test(cid))return null;const [w,a]=scope(u);
 return env.DB.prepare(`SELECT c.*,cl.name AS client_name,cl.client_ref,lw.name AS lawyer FROM cases c JOIN users cl ON cl.id=c.client_id LEFT JOIN users lw ON lw.id=c.lawyer_id WHERE c.id=? AND ${w}`).bind(cid,...a).first();
}
async function notify(env,c,msg){
 const clients=await q(env,'SELECT client_id FROM case_clients WHERE case_id=?',c.id);
 for(const client of clients)await env.DB.prepare('INSERT INTO notifications(id,user_id,case_id,message,at) VALUES(?,?,?,?,?)').bind(id(),client.client_id,c.id,msg,now()).run();
}
async function dash(env,u){
 const [w,a]=scope(u),cv=u.role==='client'?' AND d.client_visible=1':'',today=new Date().toISOString().slice(0,10);
 const cases=await q(env,`SELECT c.id,c.ref,c.title,c.parties,c.court,c.type,c.status,c.commenced,c.latest,c.archived,lw.name AS lawyer FROM cases c LEFT JOIN users lw ON lw.id=c.lawyer_id WHERE ${w} ORDER BY c.created_at DESC`,...a);
 const updates=await q(env,`SELECT x.id,x.at,x.description,x.action_taken,x.next_steps,x.upcoming_dates,c.ref AS case_ref,c.id AS case_id FROM updates x JOIN cases c ON c.id=x.case_id WHERE ${w} ORDER BY x.at DESC LIMIT 50`,...a);
 const deadlines=await q(env,`SELECT k.id,k.title,k.date,k.confirmed,c.ref AS case_ref,c.id AS case_id FROM deadlines k JOIN cases c ON c.id=k.case_id WHERE ${w} AND k.date>=? ORDER BY k.date LIMIT 50`,...a,today);
 const documents=await q(env,`SELECT d.id,d.name,d.category,d.description,d.version,d.created_at,c.ref AS case_ref,c.id AS case_id FROM documents d JOIN cases c ON c.id=d.case_id WHERE ${w}${cv} ORDER BY d.created_at DESC LIMIT 50`,...a);
 const notifications=await q(env,'SELECT id,message,at,case_id FROM notifications WHERE user_id=? AND read=0 ORDER BY at DESC LIMIT 20',u.id);
 return J({user:pub(u),cases,updates,deadlines,documents,notifications});
}
async function caseDetail(env,u,cid){
 const c=await getCase(env,u,cid);if(!c)return E(404,'Not found');
 const cv=u.role==='client'?' AND client_visible=1':'';
 const stages=await q(env,'SELECT position,name,state FROM stages WHERE case_id=? ORDER BY position',c.id);
 const updates=await q(env,'SELECT id,at,description,action_taken,next_steps,upcoming_dates FROM updates WHERE case_id=? ORDER BY at DESC',c.id);
 const deadlines=await q(env,'SELECT id,title,date,confirmed FROM deadlines WHERE case_id=? ORDER BY date',c.id);
 const documents=await q(env,`SELECT id,name,category,description,version,created_at FROM documents WHERE case_id=?${cv} ORDER BY created_at DESC`,c.id);
 await aud(env,u.id,'case_view',c.id,'-');
 return J({case:{id:c.id,ref:c.ref,title:c.title,parties:c.parties,court:c.court,court_case_no:c.court_case_no,plaintiff:c.plaintiff,defendant:c.defendant,opposing_solicitors:c.opposing_solicitors,type:c.type,status:c.status,commenced:c.commenced,next_hearing:c.next_hearing,latest:c.latest,lawyer:c.lawyer,client:u.role==='client'?u.name:c.client_name,client_ref:u.role==='client'?u.client_ref:c.client_ref,archived:c.archived,...(u.role==='client'?{}:{internal_remarks:c.internal_remarks})},stages,updates,deadlines,documents});
}
async function docGet(req,env,u,did,url){
 if(!UUID.test(did))return E(404,'Not found');const [w,a]=scope(u);
 const d=await env.DB.prepare(`SELECT d.* FROM documents d JOIN cases c ON c.id=d.case_id WHERE d.id=? AND ${w}${u.role==='client'?' AND d.client_visible=1':''}`).bind(did,...a).first();
 if(!d)return E(404,'Not found');const o=await env.FILES.get(d.r2_key);if(!o)return E(404,'Not found');
 const dl=url.searchParams.get('download')==='1'||d.content_type!=='application/pdf';
 await aud(env,u.id,dl?'document_download':'document_view',d.id,ipOf(req));
 return new Response(o.body,{headers:{'content-type':d.content_type,'content-disposition':`${dl?'attachment':'inline'}; filename="${d.name}"`,'cache-control':'private, no-store','x-content-type-options':'nosniff'}});
}
const dateOk=v=>{
 if(typeof v!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(v))return false;
 const [year,month,day]=v.split('-').map(Number),d=new Date(Date.UTC(year,month-1,day));
 return d.getUTCFullYear()===year&&d.getUTCMonth()===month-1&&d.getUTCDate()===day;
};
const loginBase=name=>name.normalize('NFKD').replace(/[\u0300-\u036f]/g,'').toLowerCase().replace(/[^a-z0-9]/g,'').slice(0,20)||'client';
async function uniqueLoginId(env,name){
 const base=loginBase(name);
 for(let n=1;n<10000;n++){
  const candidate=n===1?base:`${base}${n}`;
  if(!await env.DB.prepare('SELECT id FROM users WHERE lower(login_id)=?').bind(candidate).first())return candidate;
 }
 throw new Error('Unable to allocate a unique login ID');
}
function temporaryPassword(){
 const groups=['abcdefghijkmnopqrstuvwxyz','ABCDEFGHJKLMNPQRSTUVWXYZ','23456789','!@#$%*-_'];
 const chars=groups.map(s=>s[crypto.getRandomValues(new Uint8Array(1))[0]%s.length]);
 const all=groups.join('');
 while(chars.length<20)chars.push(all[crypto.getRandomValues(new Uint8Array(1))[0]%all.length]);
 for(let i=chars.length-1;i>0;i--){const j=crypto.getRandomValues(new Uint32Array(1))[0]%(i+1);[chars[i],chars[j]]=[chars[j],chars[i]]}
 return chars.join('');
}
async function uniqueClientRef(env){
 for(let i=0;i<5;i++){
  const ref=`CL-${crypto.randomUUID().replace(/-/g,'').slice(0,12).toUpperCase()}`;
  if(!await env.DB.prepare('SELECT id FROM users WHERE client_ref=?').bind(ref).first())return ref;
 }
 throw new Error('Unable to allocate a unique client reference');
}
async function admin(req,env,u,p,m){
 const sa=u.role==='super_admin',staff=u.role==='staff',ip=ipOf(req);
 if(m==='GET'&&p[1]==='clients'&&!p[2]){
  const clients=await q(env,`SELECT u.id,u.name,u.login_id,u.client_ref,u.contact_email,u.phone,u.correspondence_address,u.client_type,u.registration_no,u.contact_person,u.client_internal_remarks,u.active,u.account_status,
   (SELECT COUNT(*) FROM case_clients cc WHERE cc.client_id=u.id) AS case_count
   FROM users u WHERE u.role='client' ORDER BY u.created_at DESC`);
  return J({clients});
 }
 if(m==='GET'&&p[1]==='clients'&&p[2]&&!p[3]){
  if(!UUID.test(p[2]))return E(404,'Not found');
  const client=await env.DB.prepare("SELECT id,name,login_id,client_ref,contact_email,phone,correspondence_address,client_type,registration_no,contact_person,client_internal_remarks,active,account_status FROM users WHERE id=? AND role='client'").bind(p[2]).first();
  if(!client)return E(404,'Not found');
  const cases=await q(env,`SELECT c.id,c.ref,c.title,c.status,c.type,c.next_hearing,lw.name AS lawyer FROM case_clients cc JOIN cases c ON c.id=cc.case_id LEFT JOIN users lw ON lw.id=c.lawyer_id WHERE cc.client_id=? ORDER BY c.created_at DESC`,client.id);
  return J({client,cases});
 }
 if(m==='GET'&&p[1]==='cases'&&!p[2]){
  const [w,a]=scope(u),cases=await q(env,`SELECT c.id,c.ref,c.title,c.parties,c.type,c.court,c.court_case_no,c.plaintiff,c.defendant,c.opposing_solicitors,c.status,c.commenced,c.next_hearing,c.internal_remarks,c.archived,c.client_id,c.lawyer_id,lw.name AS lawyer,
   (SELECT group_concat(cc.client_id) FROM case_clients cc WHERE cc.case_id=c.id) AS client_ids,
   (SELECT group_concat(cu.name,'; ') FROM case_clients cc JOIN users cu ON cu.id=cc.client_id WHERE cc.case_id=c.id) AS client_names
   FROM cases c LEFT JOIN users lw ON lw.id=c.lawyer_id WHERE ${w} ORDER BY c.created_at DESC`,...a);
  return J({cases:cases.map(c=>({...c,client_ids:(c.client_ids||'').split(',').filter(Boolean)}))});
 }
 if(m==='GET'&&p[1]==='updates'&&!p[2]){
  const [w,a]=scope(u),updates=await q(env,`SELECT x.id,x.at,x.description,x.action_taken,x.next_steps,x.upcoming_dates,c.id AS case_id,c.ref AS case_ref FROM updates x JOIN cases c ON c.id=x.case_id WHERE ${w} ORDER BY x.at DESC LIMIT 100`,...a);
  return J({updates});
 }
 if(m==='GET'&&p[1]==='documents'&&!p[2]){
  const [w,a]=scope(u),documents=await q(env,`SELECT d.id,d.name,d.category,d.description,d.version,d.client_visible,d.created_at,c.id AS case_id,c.ref AS case_ref FROM documents d JOIN cases c ON c.id=d.case_id WHERE ${w} ORDER BY d.created_at DESC LIMIT 100`,...a);
  return J({documents});
 }
 if(m==='GET'&&p[1]==='calendar'&&!p[2]){
  const [w,a]=scope(u),deadlines=await q(env,`SELECT k.id,k.title,k.date,k.confirmed,c.id AS case_id,c.ref AS case_ref FROM deadlines k JOIN cases c ON c.id=k.case_id WHERE ${w} ORDER BY k.date LIMIT 200`,...a);
  return J({deadlines});
 }
 if(m==='GET'&&p[1]==='users'&&!p[2]){
  if(!sa)return E(403,'Forbidden');
  return J({users:await q(env,"SELECT id,name,email,login_id,role,active,created_at FROM users WHERE role IN('lawyer','staff','super_admin') ORDER BY role,name")});
 }
 if(m==='GET'&&p[1]==='audit'&&!p[2]){
  if(!sa)return E(403,'Forbidden');
  return J({events:await q(env,`SELECT a.id,a.at,a.action,a.target,a.ip,u.name AS actor FROM audit_log a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.at DESC LIMIT 200`)});
 }
 if(m==='GET'&&p[1]==='case-options'&&!p[2]){
  const clients=await q(env,"SELECT id,name,client_ref FROM users WHERE role='client' AND active=1 ORDER BY name");
  const lawyers=staff||sa?await q(env,"SELECT id,name,email FROM users WHERE role='lawyer' AND active=1 ORDER BY name"):[{id:u.id,name:u.name,email:u.email}];
  return J({clients,lawyers});
 }
 if(p[1]==='clients'&&!p[2]&&m==='POST'){
  const b=await body(req),name=S(b.name,160),type=b.client_type||'individual',contactEmail=S(b.contact_email,254)?.toLowerCase()||null;
  if(!name||!['individual','company'].includes(type)||contactEmail&&!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(contactEmail))return E(400,'Invalid client details');
  const loginId=S(b.login_id,40)||await uniqueLoginId(env,name),customPassword=b.password!==undefined&&b.password!=='';
  if(!/^[A-Za-z0-9._-]{3,40}$/.test(loginId)||customPassword&&(typeof b.password!=='string'||b.password.length<12||b.password.length>200))return E(400,'Invalid login ID or temporary password');
  if(await env.DB.prepare('SELECT id FROM users WHERE lower(login_id)=?').bind(loginId.toLowerCase()).first())return E(409,'Login ID already exists');
  const clientRef=S(b.client_ref,40)||await uniqueClientRef(env),password=customPassword?b.password:temporaryPassword(),uid=id(),created=now();
  if(await env.DB.prepare('SELECT id FROM users WHERE client_ref=?').bind(clientRef).first())return E(409,'Client reference already exists');
  const internalEmail=`client-${uid}@accounts.invalid`;
  await env.DB.prepare(`INSERT INTO users(id,email,name,role,password_hash,client_ref,active,created_at,login_id,must_change_password,password_expires_at,contact_email,phone,correspondence_address,client_type,registration_no,contact_person,client_internal_remarks)
   VALUES(?,?,?,'client',?,?,1,?,?,?,?,?,?,?,?,?,?,?)`).bind(uid,internalEmail,name,await hashPassword(password),clientRef,created,loginId,1,created+7*86400e3,contactEmail,S(b.phone,40),S(b.correspondence_address,1000),type,S(b.registration_no,80),S(b.contact_person,160),S(b.client_internal_remarks,4000)).run();
  await aud(env,u.id,'client_create',uid,ip);
  return J({id:uid,client_id:clientRef,client_ref:clientRef,name,login_id:loginId,temporary_password:password},201);
 }
 if(p[1]==='clients'&&p[2]&&!p[3]&&m==='POST'){
  if(!UUID.test(p[2]))return E(404,'Not found');
  const client=await env.DB.prepare("SELECT * FROM users WHERE id=? AND role='client'").bind(p[2]).first();
  if(!client)return E(404,'Not found');
  const b=await body(req);
  if(b.action==='reset_password'){
   if(!sa&&!staff&&u.role!=='lawyer')return E(403,'Forbidden');
   const password=temporaryPassword();
   await env.DB.prepare('UPDATE users SET password_hash=?,must_change_password=1,password_expires_at=? WHERE id=?').bind(await hashPassword(password),now()+7*86400e3,client.id).run();
   await env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(client.id).run();
   await aud(env,u.id,'client_password_reset',client.id,ip);
   return J({id:client.id,client_id:client.client_ref,client_ref:client.client_ref,name:client.name,login_id:client.login_id,temporary_password:password});
  }
  if(['suspend','deactivate','activate'].includes(b.action)){
   if(!sa&&!staff)return E(403,'Forbidden');
   const active=b.action==='activate'?1:0,status=b.action==='activate'?'active':b.action==='suspend'?'suspended':'deactivated';
   await env.DB.prepare('UPDATE users SET active=?,account_status=? WHERE id=?').bind(active,status,client.id).run();
   if(!active)await env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(client.id).run();
   await aud(env,u.id,`client_${b.action}`,client.id,ip);return J({ok:true,active:!!active});
  }
  if(b.action==='profile'){
   const name=S(b.name,160),type=b.client_type||'individual',contactEmail=S(b.contact_email,254)?.toLowerCase()||null;
   if(!name||!['individual','company'].includes(type)||contactEmail&&!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(contactEmail))return E(400,'Invalid client details');
   const clientRef=S(b.client_ref,40)||client.client_ref;
   if(await env.DB.prepare('SELECT id FROM users WHERE client_ref=? AND id!=?').bind(clientRef,client.id).first())return E(409,'Client reference already exists');
   await env.DB.prepare('UPDATE users SET name=?,client_ref=?,contact_email=?,phone=?,correspondence_address=?,client_type=?,registration_no=?,contact_person=?,client_internal_remarks=? WHERE id=?').bind(name,clientRef,contactEmail,S(b.phone,40),S(b.correspondence_address,1000),type,S(b.registration_no,80),S(b.contact_person,160),S(b.client_internal_remarks,4000),client.id).run();
   await aud(env,u.id,'client_update',client.id,ip);return J({ok:true});
  }
  return E(400,'Unknown client action');
 }
 if(m!=='POST')return E(404,'Not found');
 if(p[1]==='users'&&!p[2]){
  if(!sa)return E(403,'Forbidden');const b=await body(req),email=S(b.email,254)?.toLowerCase(),name=S(b.name,120);
  if(!email||!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)||!name||!['lawyer','staff'].includes(b.role)||typeof b.password!=='string'||b.password.length<12||b.password.length>200)return E(400,'Invalid input');
  const uid=id(),loginId=await uniqueLoginId(env,name);
  try{await env.DB.prepare('INSERT INTO users(id,email,name,role,password_hash,created_at,login_id) VALUES(?,?,?,?,?,?,?)').bind(uid,email,name,b.role,await hashPassword(b.password),now(),loginId).run()}catch(e){return E(409,'Could not create user')}
  await aud(env,u.id,'user_create',uid,ip);return J({id:uid,login_id:loginId},201);
 }
 if(p[1]==='users'&&p[2]&&!p[3]){
  if(!sa)return E(403,'Forbidden');
  const target=await env.DB.prepare("SELECT id,role FROM users WHERE id=? AND role IN('lawyer','staff')").bind(p[2]).first();
  if(!target)return E(404,'Not found');
  const b=await body(req);
  if(b.action==='delete'){
   const refs=await env.DB.prepare(`SELECT
    (SELECT COUNT(*) FROM cases WHERE lawyer_id=?) AS cases,
    (SELECT COUNT(*) FROM updates WHERE author_id=?) AS updates,
    (SELECT COUNT(*) FROM documents WHERE uploaded_by=?) AS documents`).bind(target.id,target.id,target.id).first();
   if(refs.cases||refs.updates||refs.documents)return E(409,'Cannot delete a user with assigned cases or authored records. Deactivate the account instead.');
   await env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(target.id).run();
   await env.DB.prepare('DELETE FROM users WHERE id=?').bind(target.id).run();
   await aud(env,u.id,'user_delete',target.id,ip);return J({ok:true});
  }
  if(typeof b.active!=='boolean')return E(400,'Invalid account status');
  await env.DB.prepare("UPDATE users SET active=?,account_status=? WHERE id=?").bind(b.active?1:0,b.active?'active':'deactivated',target.id).run();
  if(!b.active)await env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(target.id).run();
  await aud(env,u.id,b.active?'user_activate':'user_deactivate',target.id,ip);return J({ok:true});
 }
 if(p[1]==='cases'&&!p[2]){
  const b=await body(req),title=S(b.title,200),plaintiff=S(b.plaintiff,300),defendant=S(b.defendant,300),parties=S(b.parties,600)||[plaintiff,defendant].filter(Boolean).join(' v '),requestedClients=Array.isArray(b.client_ids)?b.client_ids:b.client_id?[b.client_id]:[],clientIds=[...new Set(requestedClients)];
  if(!title||!parties||!TYPES.includes(b.type)||!clientIds.length||clientIds.length>20||(b.commenced&&!dateOk(b.commenced))||(b.next_hearing&&!dateOk(b.next_hearing)))return E(400,'Invalid case details');
  if(!sa&&!staff&&b.lawyer_id&&b.lawyer_id!==u.id)return E(403,'Lawyers may only assign cases to themselves');
  if(!clientIds.every(UUID.test.bind(UUID)))return E(400,'Invalid client assignment');
  const marks=clientIds.map(()=>'?').join(','),clients=await q(env,`SELECT id FROM users WHERE role='client' AND active=1 AND id IN(${marks})`,...clientIds);
  if(clients.length!==clientIds.length)return E(400,'One or more selected clients are unavailable');
  const lawyerId=sa||staff?b.lawyer_id:u.id;
  const lawyer=UUID.test(lawyerId||'')&&await env.DB.prepare("SELECT id FROM users WHERE id=? AND role='lawyer' AND active=1").bind(lawyerId).first();
  if(!lawyer)return E(400,'Select an active assigned lawyer');
  const names=Array.isArray(b.stages)&&b.stages.length&&b.stages.length<=20&&b.stages.every(s=>S(s,80))?b.stages.map(s=>s.trim()):STAGES,cid=id(),ref=S(b.ref,60)||`PA-${new Date().getFullYear()}-${crypto.randomUUID().slice(0,8).toUpperCase()}`,status=S(b.status,40)||'Open',created=now();
  try{
   await env.DB.prepare(`INSERT INTO cases(id,ref,title,parties,court,type,client_id,lawyer_id,commenced,created_at,court_case_no,plaintiff,defendant,opposing_solicitors,next_hearing,internal_remarks,status)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(cid,ref,title,parties,S(b.court,200),b.type,clientIds[0],lawyer.id,b.commenced||null,created,S(b.court_case_no,120),plaintiff,defendant,S(b.opposing_solicitors,300),b.next_hearing||null,S(b.internal_remarks,4000),status).run();
  }catch(e){if(/unique/i.test(e.message||''))return E(409,'Case reference already exists');throw e}
  for(const clientId of clientIds)await env.DB.prepare('INSERT INTO case_clients(case_id,client_id,assigned_at) VALUES(?,?,?)').bind(cid,clientId,created).run();
  for(let i=0;i<names.length;i++)await env.DB.prepare('INSERT INTO stages(case_id,position,name,state) VALUES(?,?,?,?)').bind(cid,i+1,names[i],i===0?'current':'pending').run();
  if(b.next_hearing)await env.DB.prepare('INSERT INTO deadlines(id,case_id,title,date,confirmed) VALUES(?,?,?,?,1)').bind(id(),cid,'Next hearing',b.next_hearing).run();
  await aud(env,u.id,'case_create',cid,ip);return J({id:cid,ref},201);
 }
 if(p[1]==='cases'&&p[2]&&p[3]){
  const c=await getCase(env,u,p[2]);if(!c)return E(404,'Not found');
  if(p[3]==='edit'){
   const b=await body(req),title=S(b.title,200),type=b.type,plaintiff=S(b.plaintiff,300),defendant=S(b.defendant,300),parties=S(b.parties,600)||[plaintiff,defendant].filter(Boolean).join(' v '),clientIds=Array.isArray(b.client_ids)?[...new Set(b.client_ids)]:[c.client_id];
   if(!title||!parties||!TYPES.includes(type)||!clientIds.length||clientIds.length>20||(b.commenced&&!dateOk(b.commenced))||(b.next_hearing&&!dateOk(b.next_hearing)))return E(400,'Invalid case details');
   if(!sa&&!staff&&b.lawyer_id&&b.lawyer_id!==u.id)return E(403,'Lawyers may only assign cases to themselves');
   if(!clientIds.every(UUID.test.bind(UUID)))return E(400,'Invalid client assignment');
   const marks=clientIds.map(()=>'?').join(','),clients=await q(env,`SELECT id FROM users WHERE role='client' AND active=1 AND id IN(${marks})`,...clientIds);
   if(clients.length!==clientIds.length)return E(400,'One or more selected clients are unavailable');
   const lawyerId=sa||staff?b.lawyer_id||c.lawyer_id:u.id,lawyer=UUID.test(lawyerId||'')&&await env.DB.prepare("SELECT id FROM users WHERE id=? AND role='lawyer' AND active=1").bind(lawyerId).first();
   if(!lawyer)return E(400,'Select an active assigned lawyer');
   const ref=S(b.ref,60)||c.ref;
   try{
    await env.DB.prepare(`UPDATE cases SET ref=?,title=?,parties=?,court=?,type=?,client_id=?,lawyer_id=?,commenced=?,court_case_no=?,plaintiff=?,defendant=?,opposing_solicitors=?,next_hearing=?,internal_remarks=?,status=?,archived=? WHERE id=?`)
     .bind(ref,title,parties,S(b.court,200),type,clientIds[0],lawyer.id,b.commenced||null,S(b.court_case_no,120),plaintiff,defendant,S(b.opposing_solicitors,300),b.next_hearing||null,S(b.internal_remarks,4000),S(b.status,40)||c.status,b.archived===true?1:b.archived===false?0:c.archived,c.id).run();
   }catch(e){if(/unique/i.test(e.message||''))return E(409,'Case reference already exists');throw e}
   const previousClients=await q(env,'SELECT client_id FROM case_clients WHERE case_id=?',c.id);
   await env.DB.prepare('DELETE FROM case_clients WHERE case_id=?').bind(c.id).run();
   for(const clientId of clientIds)await env.DB.prepare('INSERT INTO case_clients(case_id,client_id,assigned_at) VALUES(?,?,?)').bind(c.id,clientId,now()).run();
   for(const old of previousClients)if(!clientIds.includes(old.client_id))await env.DB.prepare('DELETE FROM notifications WHERE case_id=? AND user_id=?').bind(c.id,old.client_id).run();
   const hearing=await env.DB.prepare("SELECT id FROM deadlines WHERE case_id=? AND title='Next hearing'").bind(c.id).first();
   if(b.next_hearing&&hearing)await env.DB.prepare('UPDATE deadlines SET date=?,confirmed=1 WHERE id=?').bind(b.next_hearing,hearing.id).run();
   else if(b.next_hearing)await env.DB.prepare('INSERT INTO deadlines(id,case_id,title,date,confirmed) VALUES(?,?,?,?,1)').bind(id(),c.id,'Next hearing',b.next_hearing).run();
   else if(hearing)await env.DB.prepare('DELETE FROM deadlines WHERE id=?').bind(hearing.id).run();
   await aud(env,u.id,'case_update',c.id,ip);return J({ok:true});
  }
  if(p[3]==='updates'){
   const b=await body(req),d=S(b.description,4000);if(!d)return E(400,'Invalid input');
   await env.DB.prepare('INSERT INTO updates(id,case_id,at,description,action_taken,next_steps,upcoming_dates,author_id) VALUES(?,?,?,?,?,?,?,?)').bind(id(),c.id,now(),d,S(b.action_taken,2000),S(b.next_steps,2000),S(b.upcoming_dates,500),u.id).run();
   await env.DB.prepare('UPDATE cases SET latest=? WHERE id=?').bind(d.slice(0,200),c.id).run();
   await notify(env,c,`New update on ${c.ref}`);await aud(env,u.id,'update_publish',c.id,ip);return J({ok:true},201);
  }
  if(p[3]==='deadlines'){
   const b=await body(req),t=S(b.title,200);if(!t||!dateOk(b.date))return E(400,'Invalid input');
   await env.DB.prepare('INSERT INTO deadlines(id,case_id,title,date,confirmed) VALUES(?,?,?,?,?)').bind(id(),c.id,t,b.date,b.confirmed===true?1:0).run();
   await notify(env,c,`New date added on ${c.ref}: ${t}`);await aud(env,u.id,'deadline_create',c.id,ip);return J({ok:true},201);
  }
  if(p[3]==='stages'){
   const b=await body(req);if(!Number.isInteger(b.position)||!['done','current','pending'].includes(b.state))return E(400,'Invalid input');
   await env.DB.prepare('UPDATE stages SET state=? WHERE case_id=? AND position=?').bind(b.state,c.id,b.position).run();await aud(env,u.id,'stage_update',c.id,ip);return J({ok:true});
  }
  if(p[3]==='settings'){
   const b=await body(req);await env.DB.prepare('UPDATE cases SET status=?,archived=? WHERE id=?').bind(S(b.status,40)||c.status,b.archived===true?1:b.archived===false?0:c.archived,c.id).run();await aud(env,u.id,'case_settings',c.id,ip);return J({ok:true});
  }
  if(p[3]==='documents'){
   const f=await req.formData(),file=f.get('file'),cat=f.get('category');
   if(!file||typeof file==='string'||!file.size||file.size>15e6||!CATS.includes(cat))return E(400,'Invalid input');
   const buf=new Uint8Array(await file.arrayBuffer()),h=Array.from(buf.slice(0,4));
   const ct=h[0]===0x25&&h[1]===0x50&&h[2]===0x44&&h[3]===0x46?'application/pdf':h[0]===0x89&&h[1]===0x50?'image/png':h[0]===0xff&&h[1]===0xd8?'image/jpeg':h[0]===0x50&&h[1]===0x4b?'application/vnd.openxmlformats-officedocument.wordprocessingml.document':null;
   if(!ct)return E(400,'Unsupported file type');
   const name=(S(f.get('name'),120)||file.name||'document').replace(/[^\w .()-]/g,'_').slice(0,120),key=`docs/${c.id}/${id()}`;
   const ver=(await env.DB.prepare('SELECT COALESCE(MAX(version),0)+1 AS v FROM documents WHERE case_id=? AND name=?').bind(c.id,name).first()).v,vis=f.get('client_visible')==='0'?0:1,did=id();
   await env.FILES.put(key,buf,{httpMetadata:{contentType:ct}});
   await env.DB.prepare('INSERT INTO documents(id,case_id,name,category,description,r2_key,content_type,size,version,client_visible,uploaded_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').bind(did,c.id,name,cat,S(f.get('description'),500),key,ct,buf.length,ver,vis,u.id,now()).run();
   if(vis)await notify(env,c,`New document on ${c.ref}: ${name}`);await aud(env,u.id,'document_upload',did,ip);return J({id:did,version:ver},201);
  }
 }
 return E(404,'Not found');
}
