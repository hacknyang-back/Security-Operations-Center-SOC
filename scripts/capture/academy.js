const pw = require('playwright-core'), fs=require('fs'),assert=require('node:assert/strict');
const base='https://127.0.0.1:19478', home='/learn/academy';
const units=fs.readFileSync('soc/academy/ko.txt','utf8').trim().split('\n\n').map(x=>x.split('\n').map(y=>y.split('|')));
(async()=>{
const engine=process.argv[2]||'chromium', browser=await pw[engine].launch();
try {
async function login(username) {
 const ctx=await browser.newContext({ignoreHTTPSErrors:true,baseURL:base,viewport:{width:1366,height:850}});
 const p=await ctx.newPage();
 p.setDefaultTimeout(8000);
 p.on('pageerror',e=>console.log('ERROR',e.message));
 p.on('response',r=>{if(r.status()>=400)console.log('http',r.status(),r.url())});
 await p.goto('/login');
 await p.fill('[name=username]',username);
 await p.fill('[name=password]',process.env.PW);
 await Promise.all([p.waitForURL(base+'/'), p.locator('form button').first().click()]);
 return p;
}
let p=await login('learner');
const cdp=engine==='chromium'?await p.context().newCDPSession(p):null;
const heap=async()=>{if(!cdp)return;await cdp.send('HeapProfiler.collectGarbage');return Math.round((await cdp.send('Runtime.getHeapUsage')).usedSize/1024)};
const stats=async()=>console.log(await heap(),await p.evaluate(()=>{const entries=performance.getEntriesByType('resource').concat(performance.getEntriesByType('navigation'));return [location.pathname,entries.length,entries.reduce((s,r)=>s+r.transferSize,0),entries.filter(r=>r.name.includes('academy')).length]}));
const goto=async url=>{let r=await p.goto(url);assert.equal(r.status(),200,url)};
const click=async(op,page=p)=>{await Promise.all([page.waitForNavigation(),page.click('[data-op='+op+']')]);assert(await page.locator('#academy').count())};
if (process.argv.includes('--detection')) {
 await require('./detection')(p,await login('tutor'));
 return;
}
if (process.argv.includes('--views')) {
 const views = require('./academy_views');
 await views.screens({page:p, home, base, engine, goto, click, stats});
 await views.imports(await login('tutor'));
 return;
}
await goto('/alerts');await stats();
await goto('/lab');assert(await p.isChecked('[value="01a.2"]'));
await goto('/learn');await p.click('a[href="/learn/academy"]');await p.waitForSelector('#academy');await stats();
assert((await p.innerText('#academy')).includes('LV1'));
let times=[];
for(let n=1;n<=24;n++){
 const url=home+'?unit='+n;
 await goto(url);
 await p.locator('[name=prediction]').last().check();
 if(n===1){
  await p.route('**/learn/academy',r=>r.abort(),{times:1});
  await p.click('[data-op=predict]');await p.waitForSelector('#ac-error:not([hidden])');
 }
 await click('predict');
 await p.click('[data-condition="1"]');
 assert(await p.isVisible('[data-case="1"]'));
 if(n===1){
  await p.unrouteAll();
  await stats();
 }
 const other=await p.context().newPage();await other.goto(url);
 await click('reveal');
 await other.click('[data-op=reveal]');await other.waitForSelector('#ac-error:not([hidden])');await other.close();
 assert.equal(await p.locator('#exam details').count(),6);
 await click('retry');
 async function answer(t,fail){
  const [,...rows]=units[n-1], c=rows[t%2],a=10+(n+5*t)%6+([14,21,24].includes(n)?24:0),b=1+(n+t)%4;
  const count=({3:a,6:b,10:4*b+a,11:b+9,13:5-b,21:(a+b)/2,24:180-a-b})[n]??a-b;
  for(const [i,value] of c.slice(1,5).entries()){
   const target=p.locator('#exam fieldset').nth(i).locator('label').filter({hasText:value});
   await target.locator('input').check();
  }
  await p.fill('[name=q4]',String(fail?-1:count));
  if(fail) {
   await p.reload();
   assert.equal(await p.locator('#exam input:checked').count(),4);
   assert.equal(await p.inputValue('[name=q4]'),'-1');
  }
  let start=Date.now();await click('grade');times.push(Date.now()-start);
 }
 await answer(1,true);
 assert(await p.isVisible('details[open]'));
 await click('retry');
 await p.reload();
 await answer(2,false);
 assert(await p.isVisible('.ac-pass'),'unit '+n);
 await goto(home);
 assert((await p.innerText('#academy')).includes('LV'+(1+Math.floor(n/4))));
 console.log('unit',n,'heap',await heap());
}
const backup=await (await p.request.get(home+'/export')).body();
assert(!backup.toString().includes('learner'));
await goto(home+'?project=1');
await p.locator('textarea').evaluateAll(nodes=>nodes.forEach((x,i)=>x.value='E'+(i+1)+' synthetic'));
await click('work');
const code=await p.innerText('#work-code');
const tutor=await login('tutor');
await tutor.goto(home+'?code='+code);
await tutor.locator('[name=score]').evaluateAll(nodes=>nodes.forEach(x=>x.value=8));
await click('mark',tutor);
await goto(home);
assert((await p.innerText('#academy')).includes('LV8'));
await goto('/lab');assert(await p.isChecked('[value="01a.2"]'));
p=await login('other');await goto(home);
const damaged=JSON.parse(backup);
damaged.data.project=true;
await p.setInputFiles('input[type=file]',{name:'bad.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(damaged))});
await p.click('[data-op=restore]');
await p.waitForSelector('#ac-error:not([hidden])');
await p.reload();
assert((await p.innerText('#academy')).includes('LV1'));
await p.setInputFiles('input[type=file]',{name:'records.json',mimeType:'application/json',buffer:backup});
await p.click('[data-op=restore]');
await p.waitForSelector('#ac-error:not([hidden])');
assert(/다른 계정|another account/.test(await p.innerText('#ac-error')));
await p.reload();
assert((await p.innerText('#academy')).includes('LV1'));
console.log('SUCCESS',engine,times.sort((a,b)=>a-b)[24],times[45]);
} finally {await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1})
