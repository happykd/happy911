import {getStore} from '@netlify/blobs';
import {timingSafeEqual} from 'node:crypto';
const reply=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'no-store'}});
const srcOK=s=>typeof s==='string' && /^(?:[\p{L}\p{N}_ ()-]+\.html|quiz-[a-f0-9-]{36})$/u.test(s);
const label=s=>typeof s==='string' && !!s.trim() && s.length<=100;
import {randomBytes,randomUUID,scrypt} from 'node:crypto';
import {promisify} from 'node:util';
const derive=(pass,salt)=>promisify(scrypt)(pass,salt,32,{N:32768,r:8,p:3,maxmem:67108864});
const equal=(a,b)=>a.length===b.length&&timingSafeEqual(a,b);
const shortPass=p=>typeof p==="string"&&/^\S{2,10}$/u.test(p);
const valid=p=>shortPass(p)||typeof p==='string'&&p.length<=100&&p.trim().length>=8;
const clean=({guard,...c})=>({...c,locked:!!guard});
const denied=()=>reply({error:'비밀번호를 확인하세요.'},403);
const conflict=()=>reply({error:'다른 창에서 변경되었습니다. 새로고침 후 다시 시도하세요.'},409);
export const config={rateLimit:{action:'rate_limit',aggregateBy:'ip',windowSize:60,windowLimit:300}};
export default async function(req){
 try{
 const store=getStore({name:'edu911-bank-v1',consistency:'strong'});
 const url=new URL(req.url);
 const secret=process.env.CBT_ADMIN_KEY;
 const admin=!!secret&&secret.length>=16&&equal(Buffer.from(req.headers.get('x-bank-key')||''),Buffer.from(secret));
 if(req.method==='POST'&&url.searchParams.has('upload')){
 if(!admin)return denied();
 const html=await req.text();
 if(Buffer.byteLength(html)>4000000||!/<(?:html|body|!doctype|div|main)\b/i.test(html))return reply({error:'4 MB 이하의 HTML 파일을 선택하세요.'},400);
 const key='quiz-'+randomUUID();
 await store.set(key,html);
 return reply({key});
 }
 const r=await store.getWithMetadata('catalog',{type:'json'});
 const old=r?.data??[],version=r?.etag??'';
 if(req.method==='GET'){
 if(url.searchParams.has('quiz'))return denied();
 return reply({bank:3,version,data:r?old.map(c=>({id:c.id,name:c.name,locked:true,pending:!c.guard,count:c.items.length,tree:[],items:[]})):null});
 }
 if(req.method!=='POST')return reply({},405);
 const action=url.search.slice(1);
 if(action==='access'||action==='read'){
 const {id,pass,src,name}=await req.json();
 const c=old.find(t=>t.id?t.id===id:t.name===name);
 if(!c)return denied();
 if(!admin&&!c.guard)return denied();
 if(!admin&&c.guard&&(!valid(pass)||!equal(await derive(pass,c.guard.salt),Buffer.from(c.guard.hash,'hex'))))return denied();
 if(action==='access')return reply({category:clean(c),version});
 if(!c.items.some(t=>t.src===src))return denied();
 if(!src.startsWith('quiz-'))return reply({ok:true});
 const html=await store.get(src,{type:'text'});
 return html===null?reply({},404):reply({html});
 }
 if(!admin)return denied();
 if(action==='login')return reply({data:r?old.map(clean):null,version});
 if(action!=='catalog')return reply({error:'문제은행 화면을 새로고침하세요.'},400);
 const {data,version:expected,lock}=await req.json();
 if(expected!==version)return conflict();
 if(!Array.isArray(data)||!data.length||new Set(data.map(c=>c.name)).size!==data.length||!data.every(c=>label(c.name)&&Array.isArray(c.items)&&c.items.every(i=>label(i.title)&&label(i.group)&&srcOK(i.src))))return reply({error:'분류 또는 문제 정보를 확인하세요.'},400);
 const ids=new Set();
 for(const c of data){
 if(!c.id)c.id=randomUUID();
 if(typeof c.id!=='string'||ids.has(c.id))return conflict();
 ids.add(c.id);
 delete c.locked;delete c.guard;
 const previous=old.find(t=>t.id===c.id);
 if(previous?.guard)c.guard=previous.guard;
 }
 if(old.some(c=>c.guard&&c.items.length&&!ids.has(c.id)))return conflict();
 if(lock){
 const c=data.find(t=>t.id===lock.id);
 if(!c)return conflict();
 if(lock.remove===true)return reply({error:'대분류는 공개할 수 없습니다.'},400);
 else{
 if(!shortPass(lock.pass)||lock.pass===secret)return reply({error:'공백 없는 2~10자 비밀번호를 입력하세요.'},400);
 const salt=randomBytes(16).toString('hex');
 c.guard={salt,hash:(await derive(lock.pass,salt)).toString('hex')};
 }
 }
 if(data.some(c=>!c.guard&&!old.some(t=>t.id?t.id===c.id:t.name===c.name))&&r)return reply({error:'새 대분류에는 비밀번호가 필요합니다.'},400);
 if(!r&&!lock)return reply({error:'최초 비밀번호를 설정하세요.'},400);
 const result=await store.set('catalog',JSON.stringify(data),version?{onlyIfMatch:version}:{onlyIfNew:true});
 return result.modified?reply({version:result.etag,data:data.map(clean)}):conflict();
 }catch{return reply({error:'저장소 연결과 배포 설정을 확인하세요.'},500)}
}
