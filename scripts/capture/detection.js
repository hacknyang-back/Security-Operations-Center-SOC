// Local fixtures only. Never submit a run request.
const assert = require('node:assert/strict');
module.exports = async function(viewer, admin) {
  const open = async (page,path) => assert.equal((await page.goto(path)).status(),200,path);
  const click = async (page,selector) => {
    const [response] = await Promise.all([page.waitForNavigation(),page.click(selector)]);
    assert.equal(response.status(),200,selector);
  };
  await open(viewer,'/sigma');
  await click(viewer,'form[action="/sigma/replay"] button');
  assert(await viewer.isVisible('#comparison'));
  assert.equal(await viewer.locator('form[action="/sigma/activate"]').count(),0);
  assert.equal((await viewer.goto('/intel')).status(),403);
  await open(admin,'/sigma');
  await click(admin,'form[action="/sigma/replay"] button');
  assert((await admin.innerText('#comparison')).includes('FP → TN'));
  await click(admin,'form[action="/sigma/activate"] button');
  await click(admin,'form[action="/sigma/pause"] button');
  await open(admin,'/incidents/1');
  await click(admin,'a[href="/sigma?incident=1"]');
  await click(admin,'form[action="/sigma/replay"] button');
  assert((await admin.innerText('#comparison')).includes('UNLABELLED'));
  await open(admin,'/intel');
  const stamp=Date.now();
  const doc={format:'soc-intel/1',source:'class',issued:stamp-5000,expires:stamp+60000,
    basis:'training',items:[{type:'ip',value:'203.0.113.7',state:'active'}]};
  await admin.fill('#intel-input',JSON.stringify(doc));
  await click(admin,'form[action="/intel"] button');
  assert((await admin.innerText('main')).includes('203.0.113.7'));
  await open(admin,'/incidents/1');
  await click(admin,'a[href="/playbook-designer?incident=1"]');
  await admin.fill('#order-editor [name=name]','lab-copy');
  const items=admin.locator('#designer-steps li');
  await items.nth(0).locator('[data-move="1"]').press('Enter');
  assert.equal(await items.first().getAttribute('data-index'),'1');
  await items.first().locator('[data-move="1"]').press('Enter');
  await items.nth(3).locator('input').fill('{"incident.severity":"high"}');
  await admin.fill('#order-editor [name=agent_id]','000');
  await admin.fill('#order-editor [name=src_ip]','192.0.2.1');
  await click(admin,'#order-editor [value=edit]');
  assert((await admin.innerText('#preview')).includes('보호 대상'));
  await click(admin,'#save-preview');
  assert.equal(await admin.inputValue('#order-editor [name=name]'),'lab-copy');
  let count=0;
  const url=new URL(admin.url()).origin;
  for(const path of ['/sigma','/intel','/playbook-designer','/incidents/1']){
    for(const [design,theme,lang] of [['classic','light','ko'],['dense','dark','en'],['arena','light','en'],['ember','dark','ko']]){
      await admin.context().addCookies(Object.entries({design,theme,lang}).map(([name,value])=>({name,value,url})));
      await open(admin,path);
      for(const width of [320,390,768,1366,1920,1093,911,683]){
        await admin.setViewportSize({width,height:850});
        assert(await admin.evaluate(()=>[document.documentElement,document.querySelector('.hn-main')].every(el=>!el || el.scrollWidth<=el.clientWidth+2)),[path,width,design].join(' '));
        count++;
      }
    }
  }
  console.log('DETECTION PASS',count);
};
