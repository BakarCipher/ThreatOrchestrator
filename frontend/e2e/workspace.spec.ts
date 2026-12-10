import {test,expect} from '@playwright/test';
import path from 'node:path';

test('administrator, incident, playbook dry-run and responsive navigation',async({page,request})=>{
 await page.goto('/');await expect(page.getByRole('heading',{name:'Less noise. More intelligence. Decisive response.'})).toBeVisible();
 await page.screenshot({path:path.resolve('qa/landing.png'),fullPage:true});
 await page.getByRole('link',{name:'Sign in',exact:true}).click();
 await page.getByLabel('Email address').fill('admin@example.com');await page.getByLabel('Password',{exact:true}).fill('test-only-admin-password-123');await page.getByRole('button',{name:'Enter workspace'}).click();
 await expect(page.getByRole('heading',{name:'Secure your account'})).toBeVisible();
 // Password workflow is exercised through the API in the isolated browser-test DB.
 const login=await request.post('http://127.0.0.1:8020/api/auth/login',{headers:{Origin:'http://127.0.0.1:5174'},data:{email:'admin@example.com',password:'test-only-admin-password-123'}});expect(login.ok()).toBeTruthy();
 const body=await login.json();const changed=await request.post('http://127.0.0.1:8020/api/auth/password',{headers:{Origin:'http://127.0.0.1:5174','X-CSRF-Token':body.csrf},data:{current_password:'test-only-admin-password-123',new_password:'Browser-test-password-123'}});expect(changed.ok()).toBeTruthy();
 await page.goto('/login');await page.getByLabel('Email address').fill('admin@example.com');await page.getByLabel('Password',{exact:true}).fill('Browser-test-password-123');await page.getByRole('button',{name:'Enter workspace'}).click();
 await expect(page.getByRole('heading',{name:'SOC overview.'})).toBeVisible();await expect(page.getByText('Your command center is ready',{exact:true})).toBeVisible();await page.screenshot({path:path.resolve('qa/dashboard.png'),fullPage:true,animations:'disabled'});
 await page.getByRole('link',{name:'Security Incidents',exact:true}).click();await page.getByRole('button',{name:'New incident',exact:true}).click();
 await page.getByLabel('Incident title').fill('Browser verification incident');await page.getByLabel('Description',{exact:true}).fill('Isolated QA fixture; not an operational threat.');await page.getByRole('button',{name:'Create incident',exact:true}).click();
 await expect(page.getByRole('heading',{name:'Browser verification incident.'})).toBeVisible();
 await page.getByRole('button',{name:'Evidence & notes',exact:true}).click();await page.getByLabel('Content',{exact:true}).fill('QA evidence reference, not security telemetry.');await page.getByRole('button',{name:'Add observation'}).click();await expect(page.getByText('QA evidence reference, not security telemetry.',{exact:true})).toBeVisible();
 await page.getByRole('link',{name:'Automation Playbooks',exact:true}).click();await page.getByRole('button',{name:'Create playbook'}).click();await page.getByLabel('Name',{exact:true}).fill('Browser verified workflow');await page.getByRole('button',{name:'Save version'}).click();await expect(page.getByRole('heading',{name:'Browser verified workflow.'})).toBeVisible();
 await page.getByRole('button',{name:'Run',exact:true}).click();await page.getByRole('button',{name:'Start dry-run'}).click();await expect(page.getByRole('heading',{name:'Playbook executions.'})).toBeVisible();await expect(page.getByText('Succeeded',{exact:true})).toBeVisible();
 await page.getByRole('link',{name:'Automation Playbooks',exact:true}).click();await page.getByRole('link',{name:'Open workflow'}).click();await expect(page.locator('.studio')).toBeVisible();await expect(page.locator('.workflow-node')).toHaveCount(2);await page.screenshot({path:path.resolve('qa/playbook.png'),fullPage:true,animations:'disabled'});
 await page.setViewportSize({width:390,height:844});await page.goto('/app');await expect(page.getByRole('heading',{name:'SOC overview.'})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth)).toBeTruthy();await page.getByRole('button',{name:'Open navigation'}).click();await page.getByRole('link',{name:'Alerts',exact:true}).click();await expect(page.getByRole('heading',{name:'Alert inbox.'})).toBeVisible();await expect(page.locator('.workspace')).not.toHaveClass(/mobile-open/);await page.screenshot({path:path.resolve('qa/mobile.png'),fullPage:true,animations:'disabled'});
});

test('public auth routes and narrow landing layout',async({page})=>{
 await page.setViewportSize({width:390,height:844});await page.goto('/');expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth)).toBeTruthy();
 await page.getByRole('link',{name:'Get started',exact:true}).click();await expect(page.getByRole('heading',{name:'Start your next chapter'})).toBeVisible();
 await page.goto('/forgot-password');await page.getByLabel('Email address').fill('missing@example.com');await page.getByRole('button',{name:'Send reset link'}).click();await expect(page.getByRole('status')).toContainText('If the account exists');
 await page.goto('/reset-password?token=invalid-token-long-enough');await expect(page.getByRole('heading',{name:'Choose a new password'})).toBeVisible();
});
