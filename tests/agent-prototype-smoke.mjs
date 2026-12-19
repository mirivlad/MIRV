// Browser smoke test for the standalone MIRV Agent UX prototype.
// Runs without a server and never persists data. Firefox can be selected with
// MIRV_PROTOTYPE_FIREFOX=1 (Playwright firefox must be available).
import assert from 'node:assert/strict';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {chromium, firefox} from 'playwright';

const url = pathToFileURL(resolve('prototype/agent/index.html')).href;
const fixture = resolve('tests/fixtures/mirv-agent/snapshot-offline-partial.json');
const isFirefox = process.env.MIRV_PROTOTYPE_FIREFOX === '1';
const browser = await (isFirefox ? firefox : chromium).launch({
  headless: true,
  ...(!isFirefox ? {executablePath: process.env.CHROME_BIN || '/usr/bin/google-chrome'} : {}),
});
try {
  const page = await browser.newPage({viewport: {width: 1440, height: 900}});
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  page.on('console', m => { if (m.type() === 'error') errors.push('console: ' + m.text()); });
  page.on('dialog', async d => { errors.push('unexpected browser dialog: ' + d.message()); await d.dismiss(); });

  const check = async (name, fn) => {
    assert.ok(await fn(), name);
    console.log('PASS ' + name);
  };
  const noOverflow = () => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);
  const rows = () => page.locator('main .desktop-list tbody tr').count();
  const mainText = () => page.locator('main').innerText();
  const oneHeading = async () => (await page.locator('main h1').count()) === 1;
  const go = async hash => {
    await page.evaluate(h => { location.hash = h; }, hash);
    await page.waitForFunction(h => location.hash === '#' + h && document.documentElement.dataset.page === h, hash.replace(/^#/, ''));
  };
  const submitDialog = () => page.locator('dialog button[type=submit]').click();
  const dialogError = () => page.locator('dialog #error');

  await page.goto(url + '#agents');
  await page.locator('main .desktop-list tbody tr').first().waitFor();

  // 1. Agents list, local organization filter, no global organization selector.
  await check('agents default to all accessible organizations', async () =>
    await rows() === 5 &&
    await page.locator('main #f-org').inputValue() === '' &&
    (await page.locator('main #f-org option').allTextContents()).includes('Все доступные организации') &&
    await page.locator('header select:not(#data-state)').count() === 0);
  await page.locator('main #f-org').selectOption('a');
  await check('agent organization filter is local', async () => await rows() === 2);
  await page.locator('main #f-status').selectOption('degraded');
  await check('agent status filter', async () => await rows() === 1 && (await page.locator('main').innerText()).includes('office-014'));
  await page.locator('main #f-status').selectOption('');
  await page.locator('main #f-org').selectOption('');
  await page.locator('main #f-q').fill('lab-node');
  await check('agent search', async () => await rows() === 1);
  await page.locator('main #f-org').selectOption('');
  await page.locator('main #f-q').fill('');
  await check('filters reset to all organizations', async () => await rows() === 5 && await noOverflow());

  // 2. Agent card, effective schedule, actions and dialogs.
  await go('#agent/a-02');
  await page.locator('main h1').waitFor();
  await check('agent card has one heading and one back control', async () =>
    await oneHeading() &&
    await page.locator('main h1').innerText() === 'office-014' &&
    await page.locator('main .crumb').count() === 1 &&
    (await mainText()).includes('Явное отключение'));
  await page.locator('main [data-action=agent-inventory]').click();
  await check('manual inventory command queued', async () =>
    (await page.locator('#live').innerText()).includes('Команда инвентаризации поставлена') &&
    (await mainText()).includes('inventory'));
  await page.locator('main [data-action=agent-diagnostics]').click();
  await check('diagnostics command queued', async () => (await page.locator('#live').innerText()).includes('Команда диагностики поставлена'));
  await page.locator('main [data-action=agent-rotate]').click();
  await check('confirmation dialog is modal and focus is inside', async () =>
    await page.locator('dialog').evaluate(d => d.open && d.contains(document.activeElement)));
  await submitDialog();
  await check('rotated credential is displayed once on the card', async () =>
    /mirva_[A-Za-z0-9_-]{20,}/.test(await page.locator('.secret-box code').first().innerText()));
  await page.locator('main [data-action=agent-revoke]').click();
  await submitDialog();
  await check('revoke sets revoked state', async () => (await mainText()).includes('Отозван'));
  await page.locator('main [data-action=agent-archive]').click();
  await submitDialog();
  await check('archive is reversible', async () =>
    await page.locator('main [data-action=agent-restore]').count() === 1 &&
    (await mainText()).includes('Архив'));
  await page.locator('main [data-action=agent-restore]').click();
  await submitDialog();
  await check('restore returns to active agent actions', async () =>
    await page.locator('main [data-action=agent-archive]').count() === 1);

  // 3. Registration keys, one-time secret and installation commands.
  await go('#keys');
  await page.locator('main h1').waitFor();
  await check('keys page has local all-organizations filter', async () =>
    await oneHeading() &&
    await page.locator('main #f-org').inputValue() === '' &&
    await page.locator('main tbody tr').count() === 4);
  await page.locator('main [data-action=create-key]').click();
  await submitDialog();
  await check('key creation validates label', async () =>
    await dialogError().isVisible() &&
    (await dialogError().innerText()).includes('Укажите метку'));
  await page.locator('dialog #m-label').fill('Demo key');
  await page.locator('dialog #m-scope').selectOption('org');
  await page.locator('dialog #m-org').selectOption('b');
  await page.locator('dialog #m-maxUses').fill('2');
  await submitDialog();
  await page.locator('.secret-box').waitFor();
  const keySecret = await page.locator('.secret-box code').first().innerText();
  await check('created key secret and install command shown once', async () =>
    keySecret.startsWith('mirvk_') &&
    (await page.locator('.secret-box').innerText()).includes('показывается один раз') &&
    (await page.locator('.secret-box .command-box').innerText()).includes(keySecret) &&
    !(await page.locator('main table').innerText()).includes(keySecret) &&
    await page.locator('main tbody tr').count() === 5);
  await page.locator('main [data-action=goto-install]').click();
  await page.locator('main #install-command').waitFor();
  await check('install page reuses generated secret in command', async () =>
    (await page.locator('main #install-command').innerText()).includes(keySecret) &&
    (await page.locator('main #install-command').innerText()).includes('/api/v1/mirv-agent/artifacts/install.sh'));
  for (const [tab, needle] of [['deb', 'dpkg -i'], ['rpm', 'rpm -i'], ['exe', 'mirv-agent-setup'], ['msi', 'msiexec'], ['powershell', 'install.ps1']]) {
    await page.locator(`main [data-tab=${tab}]`).click();
    await check('install tab ' + tab, async () => {
      const command = await page.locator('main #install-command').innerText();
      const selected = await page.locator(`main [data-tab=${tab}]`).getAttribute('aria-selected');
      return selected === 'true' && command.includes(needle) && command.includes(keySecret);
    });
  }
  await page.locator('main [data-action=copy-command]').click();
  await check('copy command feedback', async () => (await page.locator('#live').innerText()).includes('Скопировано'));
  await check('install page has no global organization selector', async () =>
    await page.locator('main #f-org').count() === 1 && await page.locator('main #f-org').inputValue() === '');
  await go('#keys');
  await page.locator('main [data-action=dismiss-secret]').click();
  await check('dismissed key secret is gone', async () => await page.locator('.secret-box').count() === 0 && await page.locator('main tbody tr').count() === 5);
  await page.locator('main [data-action=revoke-key][data-id=k1]').click();
  await submitDialog();
  await check('key revocation updates metadata', async () => {
    const row = page.locator('main tbody tr').filter({hasText: 'Серверы Москва'});
    return (await row.innerText()).includes('Отозван');
  });

  // 4. Schedules: inheritance, override, simple/CRON validation.
  await go('#schedules');
  await page.locator('main h1').waitFor();
  await check('schedules show local filter and effective precedence', async () =>
    await oneHeading() &&
    await page.locator('main #f-org').inputValue() === '' &&
    (await mainText()).includes('индивидуальное > группа > организация > глобальное') &&
    (await mainText()).includes('Явное отключение'));
  await page.locator('main #f-preview').selectOption('a-01');
  await check('group schedule is inherited', async () =>
    (await mainText()).includes('Правило группы') && (await mainText()).includes('21600'));
  await page.locator('main [data-action=create-schedule]').click();
  await page.locator('dialog #m-org').selectOption('home');
  await page.locator('dialog #m-kind').selectOption('interval');
  await page.locator('dialog #m-interval').fill('10');
  await submitDialog();
  await check('schedule interval validation', async () => (await dialogError().innerText()).includes('не менее 60'));
  await page.locator('dialog #m-interval').fill('7200');
  await page.locator('dialog #m-timezone').fill('Europe/Moscow');
  await submitDialog();
  await page.locator('main tbody tr').filter({hasText: 'Домашняя'}).waitFor();
  await check('organization schedule created', async () => await page.locator('main tbody tr').count() === 6);
  await page.locator('main #f-preview').selectOption('home-01');
  await check('new org schedule is effective for agent', async () =>
    (await mainText()).includes('Правило организации: Домашняя') && (await mainText()).includes('7200'));
  await page.locator('main [data-action=create-schedule]').click();
  await page.locator('dialog #m-scopeType').selectOption('agent');
  await page.locator('dialog #m-org').selectOption('a');
  await page.locator('dialog #m-scopeId').selectOption('a-01');
  await page.locator('dialog #m-kind').selectOption('cron');
  await page.locator('dialog #m-cron').fill('bad cron');
  await submitDialog();
  await check('CRON validation', async () => (await dialogError().innerText()).includes('5 полей'));
  await page.keyboard.press('Escape');
  await check('Escape closes modal and restores page', async () => !(await page.locator('dialog').evaluate(d => d.open)));
  await page.locator('main [data-action=delete-schedule][data-id=s-agent-a02]').click();
  await submitDialog();
  await check('deleting override restores inheritance', async () => {
    await page.locator('main #f-preview').selectOption('a-02');
    return (await mainText()).includes('Правило организации: Организация А') && !(await mainText()).includes('Явное отключение');
  });

  // 5. Command queue: bulk run, cancel and filters.
  await go('#commands');
  await page.locator('main h1').waitFor();
  await check('commands default to all organizations', async () =>
    await oneHeading() && await rows() === 7 && await page.locator('main #f-org').inputValue() === '');
  await page.locator('main [data-action=bulk-run]').click();
  await submitDialog();
  await check('bulk run requires selected agents', async () => (await dialogError().innerText()).includes('Выберите хотя бы одного агента'));
  await page.locator('dialog #m-org').selectOption('b');
  await check('bulk agent list follows chosen organization', async () =>
    await page.locator('dialog #m-agents input').count() === 2 &&
    (await page.locator('dialog #m-agents').innerText()).includes('lab-node'));
  await page.locator('dialog #m-org').selectOption('a');
  await page.locator('dialog #m-agents input[value=a-01]').check();
  await page.locator('dialog #m-kind').selectOption('inventory');
  await page.locator('dialog #m-expires').fill('30');
  await page.locator('dialog #m-jitter').fill('15');
  await submitDialog();
  await check('bulk commands created', async () => await rows() === 8 && (await mainText()).includes('Массовый запуск'));
  await page.locator('main [data-select-command=c2]').first().check();
  await page.locator('main [data-action=cancel-selected]').click();
  await check('selected command canceled', async () => {
    const row = page.locator('main .desktop-list tbody tr').filter({has: page.locator('[data-select-command=c2]')});
    return (await row.innerText()).includes('Отменена');
  });
  await page.locator('main #f-state').selectOption('canceled');
  await check('command state filter', async () => await rows() === 2);
  await page.locator('main #f-state').selectOption('');
  await page.locator('main [data-action=bulk-run]').click();
  await page.locator('dialog #m-agents input[value=a-01]').check();
  await submitDialog();
  await check('command batch blocks browser alert', async () => await rows() === 9 && errors.length === 0);

  // 6. Discovered devices, policies, discrepancies and stock suggestions.
  await go('#discovered');
  await page.locator('main h1').waitFor();
  await check('discovered devices default to all organizations and candidates', async () =>
    await oneHeading() &&
    await page.locator('main #f-org').inputValue() === '' &&
    await page.locator('main tbody tr').count() === 4 &&
    await page.locator('main #p-auto-a').isChecked() === false &&
    await page.locator('main #p-days-a').inputValue() === '365' &&
    (await mainText()).includes('Кандидат'));
  await page.locator('main #f-org').selectOption('a');
  await check('discovered organization filter', async () => await page.locator('main tbody tr').count() === 3);
  await page.locator('main #f-match').selectOption('ambiguous');
  await check('discovered match-state filter', async () => await page.locator('main tbody tr').count() === 1);
  await page.locator('main #p-days-a').fill('0');
  await page.locator('main [data-action=save-policy][data-org=a]').click();
  await check('retention validation does not use alert', async () => {
    const msg = page.locator('#policy-msg');
    return await msg.isVisible() && (await msg.innerText()).includes('1 до 3650');
  });
  await page.locator('main #p-days-a').fill('730');
  await page.locator('main #p-auto-a').check();
  await page.locator('main [data-action=save-policy][data-org=a]').click();
  await check('organization policy persists in memory', async () =>
    await page.locator('main #p-auto-a').isChecked() &&
    await page.locator('main #p-days-a').inputValue() === '730');
  await page.locator('main #f-org').selectOption('');
  await page.locator('main #f-match').selectOption('');
  await check('discovered filters return to all organizations', async () => await page.locator('main tbody tr').count() === 4);
  await page.locator('main [data-action=open-match][data-id=d2]').click();
  await check('match dialog shows strong and weak identifiers', async () => {
    const text = await page.locator('dialog').innerText();
    return text.includes('Сильный') && text.includes('Слабый') && text.includes('Неоднозначно');
  });
  await page.locator('dialog #m-match-action').selectOption('link_existing');
  await page.locator('dialog #m-asset').selectOption('asset-2');
  await submitDialog();
  await check('manual match resolves ambiguity without auto-creating asset', async () => {
    const row = page.locator('main tbody tr').filter({hasText: 'office-014'});
    return (await row.innerText()).includes('Сопоставлено') && (await page.locator('#live').innerText()).includes('Решение по устройству сохранено');
  });
  await page.locator('main [data-action=open-match][data-id=d3]').click();
  await page.locator('dialog #m-match-action').selectOption('create_asset');
  await submitDialog();
  await check('explicit create asset action records unrecorded decision', async () =>
    (await page.locator('main tbody tr').filter({hasText: 'new-laptop-03'}).innerText()).includes('new-laptop-03'));
  await page.locator('main [data-action=resolve-discrepancy][data-id=x1]').click();
  await check('discrepancy acknowledge', async () => (await page.locator('main #discrepancies').innerText()).includes('Принято'));
  await page.locator('main [data-action=confirm-suggestion][data-id=y1]').click();
  await page.locator('main [data-action=reject-suggestion][data-id=y2]').click();
  await check('stock suggestions require explicit confirmation', async () => {
    const text = await page.locator('main #suggestions').innerText();
    return text.includes('Подтверждено') && text.includes('Отклонено');
  });

  // 7. Offline JSON import: preview, candidate, duplicate, conflict, invalid.
  await go('#import');
  await page.locator('main h1').waitFor();
  await check('import has no global org selector and requires local org', async () =>
    await oneHeading() && await page.locator('main #f-org').inputValue() === '');
  await page.locator('main [data-action=preview-import]').click();
  await check('import requires organization write scope', async () =>
    (await page.locator('main .error').innerText()).includes('организацию с правом записи'));
  await page.locator('main #m-import-org').selectOption('a');
  await page.locator('main [data-action=load-sample]').click();
  await page.locator('main [data-action=preview-import]').click();
  await check('valid snapshot preview shows warnings and no write', async () => {
    const text = await page.locator('main').innerText();
    return text.includes('Валиден') && text.includes('Предупреждения') && text.includes('clinic-pc-08');
  });
  const sampleText = await page.locator('main #import-text').inputValue();
  const matchingSample = sampleText.replace('OFF-PC-0008', 'OFF-PC-0007');
  await page.locator('main #import-text').fill(matchingSample);
  await page.locator('main [data-action=preview-import]').click();
  await check('preview shows candidate match from strong serial', async () =>
    (await page.locator('main').innerText()).includes('clinic-pc-07'));
  await page.locator('main [data-action=load-sample]').click();
  await page.locator('main [data-action=preview-import]').click();
  await page.locator('main [data-action=commit-import]').click();
  await check('import commits discovered candidate and history', async () => {
    const text = await page.locator('main').innerText();
    return (await page.locator('#live').innerText()).includes('Импорт сохранён') &&
      text.includes('Дубликат (идемпотентно)') && text.includes('clinic-pc-08');
  });
  await page.locator('main [data-action=preview-import]').click();
  await check('repeated import is idempotent duplicate', async () =>
    (await page.locator('main').innerText()).includes('Дубликат (идемпотентно)') &&
    await page.locator('main [data-action=commit-import]').isDisabled());
  const changedText = sampleText.replace('clinic-pc-08', 'clinic-pc-09');
  await page.locator('main #import-text').fill(changedText);
  await page.locator('main [data-action=preview-import]').click();
  await check('same sample with different content conflicts', async () => {
    const text = await page.locator('main').innerText();
    return text.includes('Конфликт содержимого') && await page.locator('main [data-action=commit-import]').isDisabled();
  });
  await page.locator('main #import-text').fill('{bad json');
  await page.locator('main [data-action=preview-import]').click();
  await check('invalid JSON preview error', async () => (await page.locator('main').innerText()).includes('JSON не разобран'));
  await page.locator('main #import-text').fill(JSON.stringify({schema_version: 2, sample_id: 'x', source: 'agent'}));
  await page.locator('main [data-action=preview-import]').click();
  await check('schema v1 mismatch preview error', async () => (await page.locator('main').innerText()).includes('Нарушена схема v1'));
  await page.locator('main #import-file').setInputFiles(fixture);
  await page.locator('main #import-text').waitFor();
  await check('file upload fills snapshot textarea', async () => {
    await page.waitForFunction(() => document.querySelector('#live')?.textContent.includes('Файл загружен'));
    return (await page.locator('main #import-text').inputValue()).includes('clinic-pc-07');
  });
  await page.locator('main [data-action=preview-import]').click();
  await check('fixture preview reports warnings and errors', async () => {
    const text = await page.locator('main').innerText();
    return text.includes('Валиден') && text.includes('Предупреждения') && text.includes('Ошибки');
  });

  // Imported device appears in discovered list.
  await go('#discovered');
  await page.locator('main h1').waitFor();
  await check('imported device appears as discovered candidate', async () =>
    (await mainText()).includes('clinic-pc-08') && (await page.locator('main tbody tr').count()) === 5);

  // 8. Data states verified for every screen.
  await go('#agents');
  await page.locator('#data-state').selectOption('loading');
  await check('loading state', async () => (await mainText()).includes('Загрузка данных') && await page.locator('main [role=status]').count() === 1 && await oneHeading());
  await page.locator('#data-state').selectOption('empty');
  await check('empty state', async () => (await mainText()).includes('Записей пока нет') && await oneHeading());
  await page.locator('#data-state').selectOption('error');
  await check('error state', async () => (await mainText()).includes('Не удалось загрузить') && await page.locator('main [role=alert]').count() === 1 && await oneHeading());
  await page.locator('main [data-action=retry]').click();
  await check('retry returns to loaded state', async () => await rows() === 5);
  for (const hash of ['agents', 'keys', 'install', 'schedules', 'commands', 'discovered', 'import', 'agent/a-01']) {
    await go('#' + hash);
    await page.locator('main h1').waitFor();
    await check('screen has one heading: ' + hash, oneHeading);
    await page.locator('#data-state').selectOption('error');
    await check('error state one heading: ' + hash, async () => await oneHeading() && (await mainText()).includes('Не удалось загрузить'));
    await page.locator('#data-state').selectOption('ready');
  }

  // 9. RU/EN, light/dark, keyboard and accessibility basics.
  await go('#agents');
  await page.locator('main h1').waitFor();
  await page.locator('#locale').click();
  await check('English locale', async () =>
    await page.locator('html').getAttribute('lang') === 'en' &&
    await page.locator('main h1').innerText() === 'Agents' &&
    await page.locator('main #f-org option').first().innerText() === 'All accessible organizations');
  await page.locator('#theme').click();
  await check('dark theme toggled', async () => await page.locator('html').getAttribute('data-theme') === 'dark');
  await go('#agent/a-01');
  await page.locator('main h1').waitFor();
  await check('English agent card has one back control', async () =>
    await page.locator('main .crumb').innerText().then(t => t.includes('Back to agents')) &&
    await page.locator('main .crumb').count() === 1);
  await go('#discovered');
  await page.locator('main h1').waitFor();
  await check('English imported data survives locale change', async () => (await mainText()).includes('clinic-pc-08'));
  await check('form controls have accessible names', async () =>
    await page.evaluate(() => [...document.querySelectorAll('main input,main select,main textarea')].every(el =>
      el.type === 'hidden' || el.getAttribute('aria-label') || (el.labels && el.labels.length > 0))));
  await page.locator('#locale').click();
  await check('return to Russian', async () => await page.locator('html').getAttribute('lang') === 'ru' && await page.locator('main h1').innerText() === 'Обнаруженные устройства');

  // 10. Mobile layout without horizontal overflow, menu and modal.
  await page.setViewportSize({width: 390, height: 844});
  for (const hash of ['agents', 'keys', 'install', 'schedules', 'commands', 'discovered', 'import', 'agent/a-01']) {
    await go('#' + hash);
    await page.locator('main h1').waitFor();
    await check('mobile no overflow: ' + hash, noOverflow);
  }
  await go('#agents');
  await page.locator('main h1').waitFor();
  await check('mobile uses card list', async () => await page.locator('main .mobile-list').isVisible() && !(await page.locator('main .desktop-list').isVisible()));
  await page.locator('#menu').click();
  await check('mobile menu opens', async () => await page.locator('#sidebar').evaluate(el => el.classList.contains('open')));
  await page.locator('#nav a[href="#keys"]').click();
  await page.locator('main h1').waitFor();
  await check('mobile navigation closes menu', async () => !(await page.locator('#sidebar').evaluate(el => el.classList.contains('open'))));
  await page.locator('main [data-action=create-key]').click();
  await check('mobile modal stays in viewport', async () =>
    await page.locator('dialog').evaluate(d => d.scrollWidth <= d.clientWidth + 2) && await noOverflow());
  await page.keyboard.press('Escape');
  await check('mobile escape closes modal', async () => !(await page.locator('dialog').evaluate(d => d.open)));
  await go('#commands');
  await page.locator('main h1').waitFor();
  await check('mobile command cards visible', async () => await page.locator('main .mobile-list').isVisible() && await noOverflow());

  assert.deepEqual(errors, []);
  console.log('MIRV Agent prototype smoke passed.');
} finally {
  await browser.close();
}
