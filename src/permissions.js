export const permissionCatalog = [
 ['dashboard.view','Panoramica','Visualizzare la panoramica'],
 ['clients.view','Clienti','Visualizzare clienti e contatti'],
 ['clients.create','Clienti','Creare clienti'],
 ['clients.edit','Clienti','Modificare contatti e piano mensile'],
 ['clients.archive','Clienti','Archiviare clienti'],
 ['clients.notes.view','Clienti','Leggere le note riservate dei clienti'],
 ['clients.notes.edit','Clienti','Modificare le note riservate'],
 ['logos.edit','Clienti','Caricare o sostituire i loghi'],
 ['finances.view','Dati economici','Vedere canoni e importi'],
 ['finances.edit','Dati economici','Modificare canoni e scadenze contrattuali'],
 ['editorial.view','Piano editoriale','Visualizzare il piano editoriale'],
 ['editorial.content.edit','Piano editoriale','Modificare titolo, formato e copy'],
 ['editorial.pos','Piano editoriale','Spuntare POS · Contenuto'],
 ['editorial.vis','Piano editoriale','Spuntare VIS · Visual'],
 ['editorial.cop','Piano editoriale','Spuntare COP · Copy'],
 ['editorial.app','Piano editoriale','Spuntare APP · Approvazione'],
 ['editorial.pub','Piano editoriale','Spuntare PUB · Pubblicazione'],
 ['shootings.view','Shooting','Visualizzare gli shooting'],
 ['shootings.create','Shooting','Creare shooting'],
 ['shootings.edit','Shooting','Modificare e completare shooting'],
 ['payments.view','Pagamenti','Visualizzare scadenze e stato dei pagamenti'],
 ['payments.create','Pagamenti','Aggiungere pagamenti'],
 ['payments.edit','Pagamenti','Modificare pagamenti e segnare incassi'],
 ['settings.edit','Personalizzazione','Personalizzare i colori del proprio account']
].map(([key,group,label])=>({key,group,label}));
export const permissionKeys=permissionCatalog.map(p=>p.key);
const dependencies={
 'clients.create':['clients.view'], 'clients.edit':['clients.view'], 'clients.archive':['clients.view'],
 'clients.notes.view':['clients.view'], 'clients.notes.edit':['clients.view','clients.notes.view'], 'logos.edit':['clients.view'],
 'finances.edit':['finances.view','clients.view'],
 'editorial.content.edit':['editorial.view'], 'editorial.pos':['editorial.view'], 'editorial.vis':['editorial.view'], 'editorial.cop':['editorial.view'], 'editorial.app':['editorial.view'], 'editorial.pub':['editorial.view'],
 'shootings.create':['shootings.view'], 'shootings.edit':['shootings.view'],
 'payments.create':['payments.view','finances.view'], 'payments.edit':['payments.view','finances.view']
};
export function normalizePermissions(value={}){
 const result=Object.fromEntries(permissionKeys.map(key=>[key,value[key]===true]));
 for(const [key,required] of Object.entries(dependencies)) if(result[key] && required.some(p=>!result[p])) result[key]=false;
 return result;
}
export function permissionsFor(user){
 if(user.role!=='employee')return Object.fromEntries(permissionKeys.map(key=>[key,true]));
 let value=user.permissions_json || {};if(typeof value==='string'){try{value=JSON.parse(value);}catch{value={};}}
 return normalizePermissions(value);
}
export const can=(user,key)=>permissionsFor(user)[key]===true;
