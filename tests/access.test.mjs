import {test,before} from 'node:test';import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';import {readFileSync} from 'node:fs';
import {handle,hashPassword} from '../functions/_lib/api.js';
const raw=new DatabaseSync(':memory:');raw.exec(readFileSync(new URL('../migrations/0001_init.sql',import.meta.url),'utf8'));raw.exec(readFileSync(new URL('../migrations/0002_admin_module.sql',import.meta.url),'utf8'));raw.exec(readFileSync(new URL('../migrations/0003_account_status.sql',import.meta.url),'utf8'));raw.exec(readFileSync(new URL('../migrations/0004_client_private_notes.sql',import.meta.url),'utf8'));
const DB={prepare(sql){const st=raw.prepare(sql);let a=[];const o={bind:(...x)=>{a=x;return o},first:async()=>st.get(...a)??null,all:async()=>({results:st.all(...a)}),run:async()=>{const r=st.run(...a);return{meta:{changes:r.changes}}}};return o}};
const store=new Map(),FILES={put:async(k,v)=>{store.set(k,v)},get:async k=>store.has(k)?{body:new Response(store.get(k)).body}:null};
const env={DB,FILES},O='https://portal.test';
async function call(method,path,{body,form,cookie,ip='9.9.9.9',headers={}}={}){
 const h={'x-requested-with':'portal',origin:O,'cf-connecting-ip':ip,...headers};if(cookie)h.cookie=cookie;
 let b;if(form)b=form;else if(body){b=JSON.stringify(body);h['content-type']='application/json'}
 const r=await handle(new Request(O+path,{method,headers:h,body:b}),env);const t=await r.text();let j;try{j=JSON.parse(t)}catch{}
 return{status:r.status,json:j,text:t,res:r,cookie:(r.headers.get('set-cookie')||'').split(';')[0]};
}
const PW='correct horse battery',PDF=new Uint8Array([0x25,0x50,0x44,0x46,0x2d,0x31,0x2e,0x34,10,10]);
const login=async(identifier,ip,mode='admin',password=PW)=>(await call('POST',`/api/${mode}/login`,{body:{identifier,password},ip})).cookie;
const upload=(cookie,cid,vis='1',name='Pleading.pdf')=>{const f=new FormData();f.append('file',new Blob([PDF],{type:'application/pdf'}),name);f.append('category','Pleadings');f.append('client_visible',vis);return call('POST',`/api/admin/cases/${cid}/documents`,{form:f,cookie})};
const F={};
before(async()=>{
 raw.prepare("INSERT INTO users(id,email,name,role,password_hash,created_at) VALUES(?,?,?,?,?,?)").run('00000000-0000-0000-0000-000000000001','admin@firm.test','Admin','super_admin',await hashPassword(PW),1);
 F.admin=await login('admin@firm.test','0.0.0.1');
 const mk=async(email,role)=>(await call('POST','/api/admin/users',{cookie:F.admin,body:{email,name:email.split('@')[0],role,password:PW}})).json;
 const l1=await mk('l1@firm.test','lawyer'),l2=await mk('l2@firm.test','lawyer');F.l1=l1.id;F.l2=l2.id;
 const staff=await mk('s@firm.test','staff');F.staff=staff.id;
 const makeClient=async(name,ip)=>{const created=await call('POST','/api/admin/clients',{cookie:F.admin,body:{name,client_type:'individual'}});assert.equal(created.status,201);const temp=created.json.temporary_password,loginId=created.json.login_id;const initial=await login(loginId,ip,'client',temp);assert.ok(initial);await call('POST','/api/password',{cookie:initial,body:{current_password:temp,new_password:PW}});return{id:created.json.id,login_id:loginId,client_ref:created.json.client_ref}};
 const clientA=await makeClient('Client A','1.1.1.1'),clientB=await makeClient('Client B','2.2.2.2');F.a=clientA.id;F.b=clientB.id;F.aLogin=clientA.login_id;F.bLogin=clientB.login_id;
 const mc=async(client_id,lawyer_id,title)=>(await call('POST','/api/admin/cases',{cookie:F.admin,body:{title,parties:'X v Y',type:'Civil Litigation',client_id,lawyer_id,court:'High Court KL',commenced:'2026-01-05'}})).json.id;
 F.caseA=await mc(F.a,F.l1,'Case A');F.caseB=await mc(F.b,F.l2,'Case B');
 F.cA=await login(F.aLogin,'1.1.1.1','client');F.cB=await login(F.bLogin,'2.2.2.2','client');F.cL1=await login('l1@firm.test','3.3.3.3');F.cL2=await login('l2@firm.test','4.4.4.4');F.cS=await login('s@firm.test','5.5.5.5');
 F.docA=(await upload(F.cL1,F.caseA)).json.id;F.docAint=(await upload(F.cL1,F.caseA,'0','Internal.pdf')).json.id;F.docB=(await upload(F.cL2,F.caseB)).json.id;
});
test('1 Client A logs in and sees only their own cases',async()=>{const r=await call('GET','/api/dashboard',{cookie:F.cA});assert.equal(r.status,200);assert.deepEqual(r.json.cases.map(c=>c.title),['Case A']);assert.equal(r.json.user.name,'Client A');assert.match(r.json.user.client_ref,/^CL-[A-Z0-9]{12}$/)});
test('2 Client A cannot open Client B case (URL/ID manipulation)',async()=>{assert.equal((await call('GET',`/api/cases/${F.caseB}`,{cookie:F.cA})).status,404);assert.equal((await call('GET',`/api/cases/${F.caseA}`,{cookie:F.cA})).status,200);assert.equal((await call('GET',"/api/cases/' OR '1'='1",{cookie:F.cA})).status,404)});
test('3 Client A cannot access Client B documents; own visible doc works; internal doc hidden',async()=>{
 assert.equal((await call('GET',`/api/documents/${F.docB}`,{cookie:F.cA})).status,404);
 const ok=await call('GET',`/api/documents/${F.docA}`,{cookie:F.cA});assert.equal(ok.status,200);assert.equal(ok.res.headers.get('cache-control'),'private, no-store');assert.match((await call('GET',`/api/documents/${F.docA}?download=1`,{cookie:F.cA})).res.headers.get('content-disposition'),/^attachment/);
 assert.equal((await call('GET',`/api/documents/${F.docAint}`,{cookie:F.cA})).status,404);
 const d=await call('GET','/api/dashboard',{cookie:F.cA});assert.ok(!d.json.documents.some(x=>x.id===F.docAint));assert.ok(!d.text.includes('docs/'),'storage keys must never be exposed')});
test('4 Client cannot modify cases or use admin functions',async()=>{
 for(const [p,b] of [[`/api/admin/cases/${F.caseA}/updates`,{description:'x'}],[`/api/admin/cases/${F.caseA}/settings`,{status:'Closed'}],['/api/admin/users',{email:'z@x.test',name:'z',role:'client',password:PW}],['/api/admin/cases',{}]])assert.equal((await call('POST',p,{cookie:F.cA,body:b})).status,403)});
test('5 Unauthenticated, forged and malformed sessions are rejected',async()=>{
 assert.equal((await call('GET','/api/dashboard')).status,401);assert.equal((await call('GET','/api/dashboard',{cookie:'__Host-sid=forged'})).status,401);assert.equal((await call('GET',`/api/documents/${F.docA}`)).status,401)});
test('Client and administration login routes enforce their account roles',async()=>{
 assert.equal((await call('POST','/api/admin/login',{body:{identifier:F.aLogin,password:PW},ip:'8.1.1.1'})).status,401);
 assert.equal((await call('POST','/api/client/login',{body:{identifier:'admin@firm.test',password:PW},ip:'8.1.1.2'})).status,401);
 assert.equal((await call('GET','/api/admin/users',{cookie:F.cS})).status,403);
});
test('6 Lawyers are restricted to assigned matters; staff can manage all cases',async()=>{
 assert.equal((await call('GET',`/api/cases/${F.caseA}`,{cookie:F.cL2})).status,404);assert.equal((await call('POST',`/api/admin/cases/${F.caseA}/updates`,{cookie:F.cL2,body:{description:'x'}})).status,404);
 assert.equal((await call('GET',`/api/documents/${F.docA}`,{cookie:F.cL2})).status,404);assert.equal((await call('GET',`/api/cases/${F.caseA}`,{cookie:F.cL1})).status,200);
 const s=await call('GET','/api/dashboard',{cookie:F.cS});assert.equal(s.json.cases.length,2);assert.equal((await call('GET',`/api/cases/${F.caseA}`,{cookie:F.cS})).status,200);assert.equal((await call('POST','/api/admin/cases',{cookie:F.cS,body:{}})).status,400)});
test('Case creation options are available to authorised firm users',async()=>{
 const options=await call('GET','/api/admin/case-options',{cookie:F.admin});
 assert.equal(options.status,200);assert.ok(options.json.clients.some(c=>c.id===F.a&&c.client_ref));assert.ok(options.json.lawyers.some(l=>l.id===F.l1&&l.email));
 const lawyer=await call('GET','/api/admin/case-options',{cookie:F.cL1});assert.equal(lawyer.status,200);assert.equal(lawyer.json.lawyers.length,1);
 assert.equal((await call('GET','/api/admin/case-options',{cookie:F.cA})).status,403)});
test('Client creation returns one-time credentials and requires a password change',async()=>{
 const made=await call('POST','/api/admin/clients',{cookie:F.cL1,body:{name:'New Client',client_type:'company',contact_email:'contact@example.test',registration_no:'12345',contact_person:'Jane Contact'}});
 assert.equal(made.status,201);assert.match(made.json.login_id,/^newclient\d*$/);assert.match(made.json.client_ref,/^CL-[A-Z0-9]{12}$/);assert.ok(made.json.temporary_password.length>=20);
 const row=raw.prepare('SELECT password_hash,must_change_password,contact_email,registration_no FROM users WHERE id=?').get(made.json.id);
 assert.ok(row.password_hash.startsWith('pbkdf2$'));assert.notEqual(row.password_hash,made.json.temporary_password);assert.equal(row.must_change_password,1);assert.equal(row.contact_email,'contact@example.test');assert.equal(row.registration_no,'12345');
 raw.prepare('UPDATE users SET password_expires_at=? WHERE id=?').run(Date.now()-1,made.json.id);
 assert.equal((await call('POST','/api/client/login',{body:{identifier:made.json.login_id,password:made.json.temporary_password},ip:'11.1.1.1'})).status,401);
 raw.prepare('UPDATE users SET password_expires_at=? WHERE id=?').run(Date.now()+86400e3,made.json.id);
 const c=await login(made.json.login_id,'11.1.1.1','client',made.json.temporary_password);
 assert.equal((await call('GET','/api/dashboard',{cookie:c})).status,403);
 assert.equal((await call('POST','/api/password',{cookie:c,body:{current_password:made.json.temporary_password,new_password:PW}})).status,200);
 assert.equal((await login(made.json.login_id,'11.1.1.1','client',PW)).length>0,true);
});
test('Custom client credentials are hashed, unique, one-time, and private remarks stay staff-only',async()=>{
 const customPassword='Custom-Temporary-Password-2026!';
 const made=await call('POST','/api/admin/clients',{cookie:F.cS,body:{name:'Custom Account',login_id:'custom.client-17',password:customPassword,client_internal_remarks:'Lawyer only: confidential billing note'}});
 assert.equal(made.status,201);assert.equal(made.json.login_id,'custom.client-17');assert.equal(made.json.temporary_password,customPassword);assert.equal(made.json.client_id,made.json.client_ref);assert.equal(made.json.name,'Custom Account');
 assert.equal((await call('POST','/api/admin/clients',{cookie:F.cS,body:{name:'Duplicate',login_id:'custom.client-17'}})).status,409);
 assert.equal((await call('POST','/api/admin/clients',{cookie:F.cS,body:{name:'Weak custom password',password:'short'}})).status,400);
 const row=raw.prepare('SELECT password_hash,must_change_password,client_internal_remarks FROM users WHERE id=?').get(made.json.id);
 assert.ok(row.password_hash.startsWith('pbkdf2$'));assert.notEqual(row.password_hash,customPassword);assert.equal(row.must_change_password,1);assert.equal(row.client_internal_remarks,'Lawyer only: confidential billing note');
 const clientCookie=await login(made.json.login_id,'13.1.1.1','client',customPassword);assert.ok(clientCookie);
 assert.equal((await call('GET','/api/dashboard',{cookie:clientCookie})).status,403);
 const profile=await call('GET','/api/profile',{cookie:clientCookie});assert.equal(profile.status,200);assert.equal(profile.json.profile.login_id,'custom.client-17');assert.equal(Object.hasOwn(profile.json.profile,'client_internal_remarks'),false);
 assert.equal((await call('GET','/api/me',{cookie:clientCookie})).text.includes('confidential billing note'),false);
 const detail=await call('GET',`/api/admin/clients/${made.json.id}`,{cookie:F.cS});assert.equal(detail.json.client.client_internal_remarks,'Lawyer only: confidential billing note');
});
test('Authorised lawyers can reset a client password and receive it once',async()=>{
 const made=await call('POST','/api/admin/clients',{cookie:F.cL1,body:{name:'Lawyer-managed Client'}});
 assert.equal(made.status,201);
 const reset=await call('POST',`/api/admin/clients/${made.json.id}`,{cookie:F.cL1,body:{action:'reset_password'}});
 assert.equal(reset.status,200);assert.equal(reset.json.login_id,made.json.login_id);assert.equal(reset.json.name,'Lawyer-managed Client');assert.equal(reset.json.client_id,made.json.client_ref);assert.ok(reset.json.temporary_password.length>=20);
 const row=raw.prepare('SELECT password_hash,must_change_password,password_expires_at FROM users WHERE id=?').get(made.json.id);
 assert.ok(row.password_hash.startsWith('pbkdf2$'));assert.equal(row.must_change_password,1);assert.ok(row.password_expires_at>Date.now());
});
test('Client login UI provides office-contact help, profile/password views and portal alias',()=>{
 const html=readFileSync(new URL('../public/portal/index.html',import.meta.url),'utf8'),redirects=readFileSync(new URL('../public/_redirects',import.meta.url),'utf8'),site=readFileSync(new URL('../public/index.html',import.meta.url),'utf8');
 assert.ok(html.includes('Please contact our office to reset your password.'));
 assert.ok(html.includes("['profile','My Profile']"));assert.ok(html.includes("['password','Change Password']"));
 assert.ok(redirects.includes('/client-portal /portal/'));assert.ok(site.includes('href="/client-portal"'));
});
test('Multiple specifically assigned clients can access a case; internal remarks remain private',async()=>{
 const created=await call('POST','/api/admin/cases',{cookie:F.admin,body:{title:'Joint Matter',plaintiff:'Client A',defendant:'Client B',type:'Debt Recovery',client_ids:[F.a,F.b],lawyer_id:F.l1,internal_remarks:'Privileged internal strategy'}});
 assert.equal(created.status,201);
 const document=await upload(F.cL1,created.json.id);
 for(const cookie of [F.cA,F.cB]){
  const detail=await call('GET',`/api/cases/${created.json.id}`,{cookie});
  assert.equal(detail.status,200);assert.equal(Object.hasOwn(detail.json.case,'internal_remarks'),false);
 }
 const dashboardA=await call('GET','/api/dashboard',{cookie:F.cA}),dashboardB=await call('GET','/api/dashboard',{cookie:F.cB});
 assert.ok(dashboardA.json.cases.some(c=>c.id===created.json.id));assert.ok(dashboardB.json.cases.some(c=>c.id===created.json.id));
 assert.ok(!dashboardB.json.cases.some(c=>c.id===F.caseA));
 assert.equal((await call('GET',`/api/documents/${document.json.id}`,{cookie:F.cB})).status,200);
 assert.equal((await call('POST',`/api/admin/cases/${created.json.id}/edit`,{cookie:F.admin,body:{title:'Joint Matter',parties:'Client A v Client B',type:'Debt Recovery',client_ids:[F.a],lawyer_id:F.l1,status:'Open',archived:false,internal_remarks:'Privileged internal strategy'}})).status,200);
 assert.equal((await call('GET',`/api/cases/${created.json.id}`,{cookie:F.cB})).status,404);
 assert.equal((await call('GET',`/api/documents/${document.json.id}`,{cookie:F.cB})).status,404);
 assert.equal((await call('GET',`/api/cases/${created.json.id}`,{cookie:F.cA})).status,200);
 assert.equal((await call('GET',`/api/cases/${F.caseA}`,{cookie:F.cB})).status,404);
 assert.equal((await call('GET','/api/admin/cases',{cookie:F.cL1})).json.cases.find(c=>c.id===created.json.id).internal_remarks,'Privileged internal strategy');
});
test('Staff can create client and case records but cannot manage users or read audit logs',async()=>{
 const client=await call('POST','/api/admin/clients',{cookie:F.cS,body:{name:'Staff Client'}});
 assert.equal(client.status,201);
 const created=await call('POST','/api/admin/cases',{cookie:F.cS,body:{title:'Staff Case',parties:'A v B',type:'Other Legal Matters',client_id:client.json.id,lawyer_id:F.l2}});
 assert.equal(created.status,201);
 assert.equal((await call('POST','/api/admin/users',{cookie:F.cS,body:{email:'other@firm.test',name:'Other',role:'lawyer',password:PW}})).status,403);
 assert.equal((await call('GET','/api/admin/audit',{cookie:F.cS})).status,403);
});
test('Client reset revokes sessions; suspended and deactivated accounts cannot log in',async()=>{
 const old=F.cB;
 const reset=await call('POST',`/api/admin/clients/${F.b}`,{cookie:F.admin,body:{action:'reset_password'}});
 assert.equal(reset.status,200);assert.equal((await call('GET','/api/me',{cookie:old})).status,401);
 const first=await login(F.bLogin,'12.1.1.1','client',reset.json.temporary_password);assert.ok(first);
 assert.equal((await call('POST','/api/password',{cookie:first,body:{current_password:reset.json.temporary_password,new_password:PW}})).status,200);
 assert.equal((await call('POST',`/api/admin/clients/${F.b}`,{cookie:F.admin,body:{action:'suspend'}})).status,200);
 assert.equal(raw.prepare('SELECT account_status FROM users WHERE id=?').get(F.b).account_status,'suspended');
 assert.equal((await call('POST','/api/client/login',{body:{identifier:F.bLogin,password:PW},ip:'12.1.1.1'})).status,401);
 assert.equal((await call('POST',`/api/admin/clients/${F.b}`,{cookie:F.admin,body:{action:'activate'}})).status,200);
 assert.equal((await call('POST',`/api/admin/clients/${F.b}`,{cookie:F.admin,body:{action:'deactivate'}})).status,200);
 assert.equal(raw.prepare('SELECT account_status FROM users WHERE id=?').get(F.b).account_status,'deactivated');
 assert.equal((await call('POST','/api/client/login',{body:{identifier:F.bLogin,password:PW},ip:'12.1.1.1'})).status,401);
 assert.equal((await call('POST',`/api/admin/clients/${F.b}`,{cookie:F.admin,body:{action:'activate'}})).status,200);
 F.cB=await login(F.bLogin,'2.2.2.2','client');
});
test('7 Administrator creates and updates cases, custom stages, stage and settings changes',async()=>{
 const c=await call('POST','/api/admin/cases',{cookie:F.admin,body:{title:'Custom',parties:'P v Q',type:'Arbitration',client_id:F.a,lawyer_id:F.l1,stages:['Intake','Hearing','Award']}});assert.equal(c.status,201);
 assert.equal((await call('POST',`/api/admin/cases/${c.json.id}/stages`,{cookie:F.admin,body:{position:1,state:'done'}})).status,200);assert.equal((await call('POST',`/api/admin/cases/${c.json.id}/settings`,{cookie:F.admin,body:{status:'Concluded',archived:true}})).status,200);
 const d=await call('GET',`/api/cases/${c.json.id}`,{cookie:F.cA});assert.deepEqual(d.json.stages.map(s=>s.name),['Intake','Hearing','Award']);assert.equal(d.json.stages[0].state,'done');assert.equal(d.json.case.status,'Concluded');
 assert.equal((await call('POST','/api/admin/cases',{cookie:F.admin,body:{title:'Bad',parties:'x',type:'Nonsense',client_id:F.a,lawyer_id:F.l1}})).status,400)});
test('8 and 10 Update shows on the right client dashboard and triggers a notification',async()=>{
 const u=await call('POST',`/api/admin/cases/${F.caseA}/updates`,{cookie:F.cL1,body:{description:'Case Management fixed for 15 January 2027.',action_taken:'Documents filed',next_steps:'Await session',upcoming_dates:'2027-01-15'}});assert.equal(u.status,201);
 await call('POST',`/api/admin/cases/${F.caseA}/deadlines`,{cookie:F.cL1,body:{title:'Case Management',date:'2999-01-15',confirmed:true}});
 const a=await call('GET','/api/dashboard',{cookie:F.cA}),b=await call('GET','/api/dashboard',{cookie:F.cB});
 assert.ok(a.json.updates.some(x=>x.description.includes('15 January 2027')));assert.ok(a.json.notifications.some(n=>n.message.includes('New update')));assert.ok(a.json.deadlines.some(k=>k.title==='Case Management'&&k.confirmed===1));
 assert.ok(!b.text.includes('15 January 2027')&&!b.json.notifications.some(n=>n.message.includes('New update')),'Client B must not see A\'s update or notification');
 await call('POST','/api/notifications/read',{cookie:F.cA});assert.equal((await call('GET','/api/dashboard',{cookie:F.cA})).json.notifications.length,0)});
test('9 Documents are private: validated, versioned, not public, type-checked',async()=>{
 const v2=await upload(F.cL1,F.caseA,'1','Pleading.pdf');assert.equal(v2.json.version,2);
 const f=new FormData();f.append('file',new Blob(['<script>alert(1)</script>']),'evil.pdf');f.append('category','Pleadings');assert.equal((await call('POST',`/api/admin/cases/${F.caseA}/documents`,{form:f,cookie:F.cL1})).status,400);
 assert.equal((await upload(F.cL2,F.caseA)).status,404);assert.ok([...store.keys()].every(k=>k.startsWith('docs/')))});
test('11 Logout destroys the session; idle sessions expire',async()=>{
 const c=await login(F.bLogin,'6.6.6.6','client');assert.equal((await call('GET','/api/me',{cookie:c})).status,200);assert.equal((await call('POST','/api/logout',{cookie:c})).status,200);assert.equal((await call('GET','/api/me',{cookie:c})).status,401);
 const c2=await login(F.bLogin,'6.6.6.6','client');raw.prepare('UPDATE sessions SET last_seen=last_seen-?').run(21*60e3);assert.equal((await call('GET','/api/me',{cookie:c2})).status,401)});
test('Repeated clients and cases can be created; user deletion is safe and available',async()=>{
 const admin=await login('admin@firm.test','8.8.8.8');
 const first=await call('POST','/api/admin/clients',{cookie:admin,body:{name:'Repeat Client'}});
 const second=await call('POST','/api/admin/clients',{cookie:admin,body:{name:'Repeat Client'}});
 assert.equal(first.status,201);assert.equal(second.status,201);assert.notEqual(first.json.login_id,second.json.login_id);
 const caseBody={title:'Repeat Matter',parties:'A v B',type:'Civil Litigation',client_id:first.json.id,lawyer_id:F.l1};
 const case1=await call('POST','/api/admin/cases',{cookie:admin,body:caseBody});
 const case2=await call('POST','/api/admin/cases',{cookie:admin,body:{...caseBody,client_id:second.json.id}});
 assert.equal(case1.status,201);assert.equal(case2.status,201);assert.notEqual(case1.json.ref,case2.json.ref);

 assert.equal((await call('POST',`/api/admin/users/${F.l1}`,{cookie:admin,body:{action:'delete'}})).status,409);
 const made=await call('POST','/api/admin/users',{cookie:admin,body:{email:'delete-me@firm.test',name:'Delete Me',role:'lawyer',password:PW}});
 assert.equal(made.status,201);
 const user=raw.prepare('SELECT login_id FROM users WHERE id=?').get(made.json.id);
 const session=await login(user.login_id,'7.7.7.7');
 assert.ok(session);
 assert.equal((await call('POST',`/api/admin/users/${made.json.id}`,{cookie:admin,body:{action:'delete'}})).status,200);
 assert.equal(raw.prepare('SELECT id FROM users WHERE id=?').get(made.json.id),undefined);
 assert.equal((await call('GET','/api/me',{cookie:session})).status,401);
});
test('Brute force: 5 failures lock the account even for the right password; no user enumeration',async()=>{
 const bad=e=>call('POST','/api/client/login',{body:{identifier:e,password:'wrong-password-1'},ip:'7.7.7.7'});
 const known=await bad(F.aLogin),unknown=await bad('nobody-user');assert.equal(known.status,401);assert.equal(known.text,unknown.text);
 for(let i=0;i<4;i++)await bad(F.aLogin);assert.equal((await bad(F.aLogin)).status,429);assert.equal((await call('POST','/api/client/login',{body:{identifier:F.aLogin,password:PW},ip:'8.8.8.8'})).status,429)});
test('CSRF and injection: missing header or foreign origin rejected; SQLi login fails',async()=>{
 assert.equal((await call('POST','/api/logout',{cookie:F.cL1,headers:{'x-requested-with':''}})).status,403);assert.equal((await call('POST','/api/logout',{cookie:F.cL1,headers:{origin:'https://evil.test'}})).status,403);
 assert.equal((await call('POST','/api/client/login',{body:{identifier:"' OR 1=1 --",password:"' OR '1'='1"},ip:'10.0.0.1'})).status,401)});
test('Passwords are hashed and the audit log records activity',async()=>{
 assert.ok(raw.prepare('SELECT password_hash FROM users').all().every(r=>r.password_hash.startsWith('pbkdf2$')&&!r.password_hash.includes(PW)));
 const acts=new Set(raw.prepare('SELECT action FROM audit_log').all().map(r=>r.action));for(const a of ['login','login_failed','logout','document_upload','document_view','document_download','update_publish','case_create','case_view','client_create','client_password_reset','client_suspend','client_activate'])assert.ok(acts.has(a),a)});
