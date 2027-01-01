// 합성 계정 전용. PC 확대는 1366px에서 같은 CSS 너비로 줄여 재배치 여부를 검사한다.
const assert = require('node:assert/strict');
const fs = require('node:fs');

async function screens({page, home, base, engine, goto, click, stats}) {
  await goto('/integrations/events');
  assert.equal(await page.locator('form[action$="/control"],form[action$="/preview"]').count(),0);
  const csrf = await page.getAttribute('meta[name="csrf"]','content');
  const denied = await page.request.post('/integrations/events/control',{
    form:{_csrf:csrf,operation:'pause'},headers:{Origin:base}
  });
  assert.equal(denied.status(),403);
  console.log('viewer control denied PASS');
  await goto('/alerts');
  await stats();
  assert.equal(await page.evaluate(() =>
    performance.getEntriesByType('resource').filter(r => r.name.includes('academy')).length), 0);
  await goto(home);
  await stats();
  await goto(home + '?unit=10&demo=1');
  await page.locator('[name=prediction]').last().check();
  await click('predict');
  await stats();
  const unit = page.url();
  await page.locator('[data-node="8"]').focus();
  await page.keyboard.press('Enter');
  assert(await page.isVisible('[data-note="8"]'));
  await page.click('#present');
  await page.click('#present');
  await click('reveal');
  await goto(home);
  assert((await page.innerText('#academy')).includes('LV1'));

  const widths = [320, 390, 768, 1366, 1920, ...[1.25, 1.5, 2].map(z => Math.round(1366/z))];
  let total = 0;
  for (const design of ['classic','ember','arena','dense']) {
    for (const theme of ['dark','light']) {
      for (const lang of ['ko','en']) {
        const values = Object.entries({design,theme,lang});
        await page.context().addCookies(values.map(([name,value]) => ({name,value,url:base})));
        await goto(unit);
        assert.equal(await page.getAttribute('html','lang'),lang);
        assert.equal(await page.getAttribute('html','data-theme'),theme);
        assert.equal(await page.getAttribute('html','data-skin') || await page.getAttribute('html','data-design'),design);
        for (const width of widths) {
          await page.setViewportSize({width, height:850});
          const extra = await page.evaluate(() =>
            Math.max(...['html','main','#academy'].map(selector => {
              const el = document.querySelector(selector);
              return el.scrollWidth - el.clientWidth;
            })));
          assert(extra <= 2, [design,theme,lang,width,extra].join(' '));
          total++;
        }
      }
    }
  }
  console.log('matrix',engine,total);
  if (engine === 'chromium') {
    const session = await page.context().newCDPSession(page);
    await page.setViewportSize({width:1366,height:920});
    for (const pageScaleFactor of [1.25,1.5,2,1]) {
      await session.send('Emulation.setPageScaleFactor',{pageScaleFactor});
      await page.waitForFunction(f => Math.abs(visualViewport.scale-f) < 0.01, pageScaleFactor);
      await page.locator('[data-node="9"]').focus();
      await page.keyboard.press('Enter');
      assert(await page.isVisible('[data-note="9"]'));
    }
    await session.detach();
    console.log('visualViewport zoom PASS');
  }
  for (const path of ['/','/alerts?view=list','/incidents/1?tab=timeline','/incidents/1?tab=evidence',
                      '/explorer','/learn','/lab',home+'?project=1']) {
    await goto(path);
    await page.keyboard.press('Tab');
  }
  await page.emulateMedia({media:'print'});
  assert.equal(await page.locator('.ac-case:visible').count(),6);
  assert.equal(await page.locator('.ac-paper:visible').count(),60);
  assert.equal(await page.locator('#print:visible').count(),0);
  console.log('A4 print CSS PASS');
  if (engine === 'chromium') {
    const pdf = await page.pdf({preferCSSPageSize:true});
    assert.equal(pdf.toString('latin1').match(/\/Type\s*\/Page\b/g).length,7);
  }
}

async function imports(page) {
  const files = JSON.parse(fs.readFileSync(0, 'utf8'));
  const path = '/integrations/events';
  for (const kind of ['eve','nft','lac','ksc','eve']) {
    await page.goto(path);
    await page.selectOption('select[name=kind]',kind);
    await page.setInputFiles('input[type=file]',{
      name:kind+'.txt', mimeType:'text/plain', buffer:Buffer.from(files[kind])
    });
    for (const action of ['preview','import']) {
      const [response] = await Promise.all([
        page.waitForNavigation(),page.click('form[action$="/'+action+'"] button')
      ]);
      assert(response.ok());
      assert(!(await page.innerText('body')).includes('private-canary'));
    }
  }
  assert((await page.innerText('main')).includes('중복 1'));
  await page.goto(path+'?product=FAC');
  assert.equal(await page.locator('table').last().locator('tbody tr').count(),2);
  await page.goto(path+'?id=1');
  await page.fill('input[name=incident]','1');
  await Promise.all([page.waitForNavigation(), page.click('form[action$="/link"] button')]);
  for (const tab of ['timeline','evidence']) {
    await page.goto('/incidents/1?tab='+tab);
    assert(await page.locator('a[href="/integrations/events?id=1"]').count(),tab);
  }
  await page.goto('/incidents/1?tab=timeline&order=collected');
  assert((await page.innerText('main')).includes('Wazuh ·'));
  await page.goto(path);
  const control = op => Promise.all([page.waitForNavigation(),page.click('form[action$="/control"] button[value='+op+']')]);
  await control('pause');
  const sample = JSON.parse(files.lac);
  sample.items[0].target = 'automatic-node';
  sample.items[0].ts = Date.now()/1000;
  fs.writeFileSync(process.env.INBOX+'/audit.json',JSON.stringify(sample));
  await page.goto(path+'?method=auto');
  assert(!(await page.innerText('main')).includes('automatic-node'));
  await control('resume');
  await page.selectOption('select[name=method]','auto');
  await page.selectOption('select[name=period]','24h');
  await Promise.all([page.waitForNavigation(),page.click('form:has(select[name=method]) button')]);
  // 완결 파일은 3초 주기 두 번 확인한 뒤 반입한다.
  for (let i=0;i<9 && !(await page.innerText('main')).includes('automatic-node');i++){
    await page.waitForTimeout(1000);
    await page.reload();
  }
  assert((await page.innerText('main')).includes('automatic-node'));
  await page.click('a[href*="?source="]');
  assert((await page.innerText('main')).includes('automatic-node'));
  console.log('automatic imports PASS');
  const input = process.env.INBOX+'/audit.json';
  const publish = body => {
    fs.writeFileSync(input+'.tmp',body);
    fs.renameSync(input+'.tmp',input);
  };
  const waitFor = async text => {
    for(let i=0;i<12;i++){
      await page.reload();
      const body=await page.innerText('main');
      assert(!body.includes('audit.json') && !body.includes('private-canary'));
      if(body.includes(text)) return;
      await page.waitForTimeout(1000);
    }
    assert.fail(text);
  };
  publish('{"private-canary":');
  await waitFor('형식 오류');
  sample.items[0].id += 100;
  sample.items[0].target = 'recovered-node';
  publish(JSON.stringify(sample));
  await waitFor('recovered-node');
  console.log('invalid file recovery PASS');
  for (const width of [320,390,768,1366,1920,1093,911,683]) {
    await page.setViewportSize({width, height:850});
    for (const route of [path,path+'?id=1','/alerts','/incidents/1?tab=timeline']) {
      const response = await page.goto(route);
      assert(response.ok());
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 2), route);
    }
  }
  let combinations = 0;
  const url = new URL(page.url()).origin;
  for (const design of ['classic','ember','arena','dense']) {
    for (const theme of ['dark','light']) {
      for (const lang of ['ko','en']) {
        await page.context().addCookies(Object.entries({design,theme,lang}).map(([name,value]) => ({name,value,url})));
        await page.goto(path);
        const panel = await page.innerText('main');
        const labels = lang==='ko'
          ? ['자동 파일 수집','최근 확인','마지막 신규 이벤트 반입','마지막 처리 위치 갱신','최근 처리 지연','최근 처리 속도','마지막 신규 묶음의 최근 발생']
          : ['Automatic file collection','Last check','Last new event import','Last processing advance','Latest receipt lag','Recent processing rate','Latest occurrence in last new batch'];
        for (const label of labels) assert(panel.includes(label),label);
        assert(!panel.includes('audit.json') && !panel.includes('private-canary'));
        assert.equal(await page.getAttribute('html','data-theme'),theme);
        assert.equal(await page.getAttribute('html','data-skin') || await page.getAttribute('html','data-design'),design);
        for (const width of [320,390,768,1366,1920,1093,911,683]) {
          await page.setViewportSize({width,height:850});
          assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 2),
            [design,theme,lang,width].join(' '));
          combinations++;
        }
      }
    }
  }
  console.log('imports PASS',combinations);
}

module.exports = {screens, imports};
