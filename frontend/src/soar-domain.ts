export const roles=['SUPER_ADMIN','SOC_MANAGER','SOC_ANALYST','VIEWER'] as const;
export function canManage(role:string){return role==='SUPER_ADMIN'||role==='SOC_MANAGER'}
export function canWrite(role:string){return roles.includes(role as typeof roles[number])&&role!=='VIEWER'}
export function reputation(score:number|null){return score===null?'Unknown':score>=90?'Critical':score>=70?'High':score>=40?'Medium':'Low'}
export function parseExecutionContext(values:Record<string,string>){const result:Record<string,string|number>={};for(const key of ['incident_id','alert_id','indicator_id'])if(values[key]){const n=Number(values[key]);if(!Number.isSafeInteger(n)||n<1)throw new Error('Context IDs must be positive integers');result[key]=n}if(values.value)result.value=values.value;return result}
