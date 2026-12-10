export type Row=Record<string,any>;
let csrf='';
export function setCsrf(value:string){csrf=value}
export async function api(path:string,method='GET',body?:unknown){
 const upload=body instanceof FormData;
 const response=await fetch('/api'+path,{method,credentials:'include',headers:{...(!upload?{'Content-Type':'application/json'}:{}),...(method!=='GET'?{'X-CSRF-Token':csrf}:{})},body:body===undefined?undefined:upload?body:JSON.stringify(body)});
 if(!response.ok){const error=await response.json().catch(()=>({detail:'Backend connection unavailable'}));if(response.status===401&&!path.startsWith('/auth'))window.dispatchEvent(new Event('session-expired'));throw new Error(typeof error.detail==='string'?error.detail:error.detail?.map((x:Row)=>x.msg).join('; ')||'Request failed')}
 const result=await response.json();if(result.csrf)setCsrf(result.csrf);return result;
}
export function date(v:string){return v?new Date(v).toLocaleString():'—'}
export function human(v:string){return v.replaceAll('_',' ').replaceAll('.',' ')}
