// Usage: ADMIN_PASSWORD='cysiow06052021' node scripts/create-admin.mjs cysiow@pachambers.com "cysiow"
// Prints SQL; run it with: npx wrangler d1 execute pa-portal --remote --command "<5a32598d-177e-4013-af24-1bb1c9df258b>"
import {hashPassword} from '../functions/_lib/api.js';
const [email,name]=process.argv.slice(2),pw=process.env.ADMIN_PASSWORD;
if(!email||!name||!pw||pw.length<12){console.error('Need email, name and ADMIN_PASSWORD (12+ chars).');process.exit(1)}
const esc=s=>s.replace(/'/g,"''");
const loginId=`admin_${crypto.randomUUID().replace(/-/g,'').slice(0,8)}`;
console.log(`INSERT INTO users(id,email,name,role,password_hash,created_at,login_id) VALUES('${crypto.randomUUID()}','${esc(email.toLowerCase())}','${esc(name)}','super_admin','${await hashPassword(pw)}',${Date.now()},'${loginId}');`);
