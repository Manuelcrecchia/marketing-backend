import 'dotenv/config';
import {initDatabase,pool} from './db.js';
const email=process.argv[2]?.trim().toLowerCase();
if(!email){console.error('Uso: npm run admin:promote -- email-del-tuo-account');process.exit(1);}
await initDatabase();
try{const [rows]=await pool.query("SELECT id FROM owners WHERE email=? AND role!='employee'",[email]);if(!rows.length)throw new Error('Account titolare non trovato. Nessun account modificato.');await pool.query("UPDATE owners SET role='platform_admin',enabled=TRUE WHERE id=?",[rows[0].id]);console.log('Account abilitato come amministratore MV TechCore.');}finally{await pool.end();}
