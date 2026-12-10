import {describe,it,expect} from 'vitest';
import {canManage,canWrite,reputation,parseExecutionContext} from './soar-domain';
describe('workspace decisions',()=>{
 it('keeps viewers read only and restricts management',()=>{expect(canWrite('VIEWER')).toBe(false);expect(canWrite('SOC_ANALYST')).toBe(true);expect(canManage('SOC_ANALYST')).toBe(false);expect(canManage('SOC_MANAGER')).toBe(true);expect(canWrite('unknown')).toBe(false)});
 it('does not assign a benign score to missing observations',()=>{expect(reputation(null)).toBe('Unknown');expect(reputation(0)).toBe('Low');expect(reputation(40)).toBe('Medium');expect(reputation(70)).toBe('High');expect(reputation(90)).toBe('Critical')});
 it('passes only selected context fields with numeric IDs',()=>{expect(parseExecutionContext({incident_id:'4',alert_id:'',value:'example.com',unexpected:'ignored'})).toEqual({incident_id:4,value:'example.com'});expect(()=>parseExecutionContext({incident_id:'-1'})).toThrow();expect(()=>parseExecutionContext({alert_id:'abc'})).toThrow()});
});
