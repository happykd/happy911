import {getStore} from '@netlify/blobs';
import {timingSafeEqual} from 'node:crypto';
const reply=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'no-store'}});
const srcOK=s=>typeof s==='string' && /^(?:[\p{L}\p{N}_ ()-]+\.html|quiz-[a-f0-9-]{36})$/u.test(s);
const label=s=>typeof s==='string' && !!s.trim() && s.length<=100;
export default async function(req){
 try{
 const store=getStore({name:'edu911-bank-v1',consistency:'strong'});
 const url=new URL(req.url);
 if(req.method==='GET'){
   const key=url.searchParams.get('quiz');
   if(key){
     if(!srcOK(key)||!key.startsWith('quiz-'))return reply({},400);
     const html=await store.get(key,{type:'text'});
     return html===null?reply({},404):reply({html});
   }
   const r=await store.getWithMetadata('catalog',{type:'json'});
   return reply({data:r?.data??null,version:r?.etag??''});
 }
 if(req.method!=='POST')return reply({},405);
 const secret=process.env.CBT_ADMIN_KEY;
 if(!secret||secret.length<16)return reply({error:'Netlify에 CBT_ADMIN_KEY 설정이 필요합니다.'},503);
 const actual=Buffer.from(req.headers.get('x-bank-key')||'');
 const expected=Buffer.from(secret);
 if(actual.length!==expected.length||!timingSafeEqual(actual,expected))return reply({error:'관리자 키를 확인하세요.'},403);
 if(url.searchParams.has('login'))return reply({ok:true});
 if(url.searchParams.has('upload')){
 const html=await req.text();
 if(Buffer.byteLength(html)>4000000||!/<(?:html|body|!doctype|div|main)\b/i.test(html))return reply({error:'4 MB 이하의 HTML 파일을 선택하세요.'},400);
 const key='quiz-'+crypto.randomUUID();
 await store.set(key,html);
 return reply({key});
 }
 const {data,version}=await req.json();
 if(!Array.isArray(data)||!data.length||new Set(data.map(c=>c.name)).size!==data.length||!data.every(c=>label(c.name)&&Array.isArray(c.items)&&c.items.every(i=>label(i.title)&&label(i.group)&&srcOK(i.src))))return reply({error:'분류 또는 문제 정보를 확인하세요.'},400);
 const result=await store.set('catalog',JSON.stringify(data),version?{onlyIfMatch:version}:{onlyIfNew:true});
 return result.modified?reply({version:result.etag}):reply({error:'다른 창에서 변경되었습니다. 새로고침 후 다시 시도하세요.'},409);
 }catch{return reply({error:'저장소 연결과 배포 설정을 확인하세요.'},500)}
}
