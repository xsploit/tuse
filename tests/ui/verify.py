"""UI behaviour test + screenshots against tests/ui/mock.mjs.

    PORT=47803 node tests/ui/mock.mjs &  python tests/ui/verify.py <screenshot dir>
"""
import sys
from pathlib import Path
from playwright.sync_api import expect, sync_playwright
out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
errors = []
def tiny_png():
    # a real 2x2 PNG, built here so the test needs no image file
    import struct, zlib
    chunk = lambda kind, data: struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xffffffff)
    rows = b''.join(b'\x00' + b'\xff\x40\x40' * 2 for _ in range(2))
    return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 2, 2, 8, 2, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(rows)) + chunk(b'IEND', b'')
def at_end(page):
    # the page's CSP blocks wait_for_function, so poll from here
    for _ in range(50):
        if page.locator('#page').evaluate('(node) => node.scrollHeight - node.scrollTop - node.clientHeight') < 40:
            return
        page.wait_for_timeout(100)
    away = page.locator('#page').evaluate('(node) => [node.scrollHeight, node.scrollTop, node.clientHeight]')
    raise AssertionError(f'chat did not reach its newest message (height, top, view: {away})')
with sync_playwright() as pw:
    # Edge first; Chrome when Edge cannot start (for example halfway through an update)
    def launch(channel):
        return pw.chromium.launch(channel=channel, headless=True, args=['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream'])
    try:
        browser = launch('msedge')
    except Exception as e:
        print('Edge did not start, using Chrome:', str(e).splitlines()[0])
        browser = launch('chrome')
    for width, height in [(390,844),(1440,900)]:
        page = browser.new_page(viewport={'width':width,'height':height},accept_downloads=True)
        page.on('pageerror', lambda e: errors.append(str(e)))
        page.on('console', lambda m: errors.append(m.text) if m.type == 'error' else None)
        page.goto('http://127.0.0.1:47803/#token=ui-mock')
        page.locator('.approval').first.wait_for()
        page.get_by_role('button',name='Draft the checklist',exact=True).wait_for()
        page.get_by_role('button',name='Download workshop-notes.txt',exact=True).wait_for()
        # the chat opens at its newest message, and the round arrow brings you back after scrolling up
        away = '(node) => node.scrollHeight - node.scrollTop - node.clientHeight'
        to_end = page.get_by_role('button',name='Jump to the newest message',exact=True)
        at_end(page)
        expect(to_end).to_be_hidden()
        # a photo that finishes loading after the chat is drawn still leaves you at the newest message
        page.evaluate("document.styleSheets[0].insertRule('#content > :last-child{padding-bottom:600px}', document.styleSheets[0].cssRules.length)")
        at_end(page)
        page.evaluate("document.styleSheets[0].deleteRule(document.styleSheets[0].cssRules.length - 1)")
        page.locator('#page').evaluate('(node) => node.scrollTop = 0')
        if page.locator('#page').evaluate(away) > 200:
            expect(to_end).to_be_visible()
            page.screenshot(path=out / f'{width}-ToEnd.png')
            to_end.click()
            at_end(page)
            expect(to_end).to_be_hidden()
            page.locator('#page').evaluate('(node) => node.scrollTop = 0')
        page.screenshot(path=out / f'{width}-Chat.png')
        page.locator('#page').evaluate('(node) => node.scrollTop = node.scrollHeight')
        # voice message: trash drops it, stop edits, the arrow sends
        record = page.get_by_role('button',name='Record a voice message')
        record.click()
        page.locator('#recorder time',has_text='0:02').wait_for()
        assert page.locator('#recorder .wave i').count() > 12
        page.screenshot(path=out / f'{width}-Recorder.png')
        page.get_by_role('button',name='Delete the recording').click()
        assert page.locator('#recorder').count() == 0 and page.locator('#message').input_value() == ''
        record.click()
        page.wait_for_timeout(1300)
        page.get_by_role('button',name='Stop and edit the text').click()
        expect(page.locator('#message')).to_have_value('Remind me to label the bins.')
        page.locator('#message').fill('')
        record.click()
        page.wait_for_timeout(1300)
        page.get_by_role('button',name='Send the voice message').click()
        page.locator('#content').get_by_text('Remind me to label the bins.').first.wait_for()
        assert page.locator('#message').input_value() == ''
        if width == 390:
            page.locator('.approval').first.evaluate('(node) => node.scrollIntoView({block:"center"})')
            page.screenshot(path=out / f'{width}-Chat-approval.png')
            page.get_by_role('button',name='Open profile').click()
        for tab, title in [('Activity','2 scheduled tasks'),('Approvals','Approvals history'),('Identity','MEMORY'),('Screen','Live agent screen')]:
            page.get_by_role('button',name=tab,exact=True).click()
            page.get_by_text(title,exact=True).wait_for()
            if tab == 'Screen':
                # noVNC resolves this relative to /screen/, so it must not repeat the folder
                assert 'path=ws%3Fshow%3Dbrowser%26token' in page.locator('#agent-screen').get_attribute('src')
                page.frame_locator('#agent-screen').get_by_text('Workshop station · View only').wait_for()
            page.screenshot(path=out / f'{width}-Panel-{tab}.png')
        page.get_by_role('button',name='Close profile').click()
        for name, title in [('Feed','Workshop station is ready'),('Ideas','Organize the spare bins'),('Goals','Tracking'),('Library','Workshop board'),('Settings','Your agent')]:
            page.get_by_role('button',name=name,exact=True).click()
            page.get_by_text(title,exact=False).first.wait_for()
            page.screenshot(path=out / f'{width}-{name}.png')
        if width == 390:
            page.close()
            continue
        page.get_by_role('button',name='Goals',exact=True).click()
        page.locator('.goal',has_text='Keep the workshop station healthy').get_by_label('More options').click()
        page.get_by_role('button',name='Read briefings (1)').click()
        page.get_by_text('All checks were fine this week.').wait_for()
        page.get_by_role('button',name='Close',exact=True).click()
        page.get_by_role('button',name='Library',exact=True).click()
        page.get_by_role('button',name='People',exact=True).click()
        page.locator('.grid').get_by_role('button',name='Sam',exact=True).click()
        page.get_by_role('dialog').get_by_text('next door').wait_for()
        page.get_by_role('button',name='Close',exact=True).click()
        page.get_by_role('button',name='Daily log',exact=True).click()
        page.get_by_role('button',name='2026-12-01',exact=True).wait_for()
        page.get_by_role('button',name='Spaces',exact=True).click()
        page.get_by_role('button',name='Workshop board',exact=True).click()
        space = page.frame_locator('iframe[title="Workshop board"]')
        space.get_by_role('button',name='Mark inventory checked').click()
        space.get_by_role('button',name='Checked',exact=True).wait_for()
        page.get_by_role('button',name='Close',exact=True).click()
        page.get_by_role('button',name='Chat',exact=True).click()
        # back from other pages, the chat still opens at its newest message and follows a photo that loads late
        page.locator('#content > article.turn').last.wait_for()
        at_end(page)
        page.evaluate("document.styleSheets[0].insertRule('#content > :last-child{padding-bottom:600px}', document.styleSheets[0].cssRules.length)")
        at_end(page)
        page.evaluate("document.styleSheets[0].deleteRule(document.styleSheets[0].cssRules.length - 1)")
        # links inside bold text, and bare addresses, become links; unsafe ones stay text
        links = page.evaluate(r"""() => { const d = document.createElement('div');
          renderResult(d, "- **[Dispatch is retiring](https://mail.example/a)** soon\n- **Access for [Composio](https://mail.example/b).** See https://example.com/x. [bad](javascript:alert(1))");
          return [...d.querySelectorAll('a')].map(a => a.textContent + ' ' + a.getAttribute('href')); }""")
        assert links == ['Dispatch is retiring https://mail.example/a', 'Composio https://mail.example/b', 'example.com/x https://example.com/x'], links
        # a question answered by typing something else: its answers are locked, none ticked
        old = page.get_by_role('button',name='Draft the checklist',exact=True)
        assert old.is_disabled() and old.get_attribute('aria-pressed') == 'false'
        page.fill('#message', 'Draft the checklist')
        page.keyboard.press('Enter')
        # the reply to this message (older replies say the same words)
        newest = page.locator('article.turn', has_text='Draft the checklist').last
        newest.get_by_text('Here is a mock reply',exact=False).wait_for()
        # the newest reply's answers can be tapped; the picked one gets the tick
        newest.get_by_role('button',name='Show a shorter version',exact=True).click()
        page.locator('.quick.picked',has_text='Show a shorter version').wait_for()
        with page.expect_download() as download:
            page.get_by_role('button',name='Download workshop-notes.txt',exact=True).click()
        assert download.value.suggested_filename == 'workshop-notes.txt'
        # a photo shows its picture: the page's own rules (CSP) must allow the blob: address it is drawn from
        page.locator('#files').set_input_files({'name':'dot.png','mimeType':'image/png','buffer':tiny_png()})
        page.get_by_role('button',name='Remove dot.png',exact=True).wait_for()
        drawn = 0
        for _ in range(50):
            drawn = page.evaluate("Math.max(0, ...[...document.querySelectorAll('#attachments img')].map(i => i.complete ? i.naturalWidth : 0))")
            if drawn: break
            page.wait_for_timeout(100)
        assert drawn > 0, 'the attached photo did not draw: ' + page.evaluate("[...document.querySelectorAll('#attachments img')].map(i => i.src.slice(0, 30)).join(', ') || 'no img'")
        page.get_by_role('button',name='Remove dot.png',exact=True).click()
        page.locator('#files').set_input_files({'name':'demo.txt','mimeType':'text/plain','buffer':b'hello'})
        page.get_by_role('button',name='Remove demo.txt',exact=True).wait_for()
        page.get_by_role('textbox',name='Message',exact=True).fill('Read the attached demo.')
        page.get_by_role('button',name='Send',exact=True).click()
        page.get_by_text('Read the attached demo.',exact=True).wait_for()
        # times are on the Pi's clock (UTC-7 in the mock), whatever zone the browser is in
        assert page.evaluate("time(0)") == '5:00 PM', page.evaluate("time(0)")
        # a sent message shows at once, at the bottom, as your blue bubble, before the Pi has answered
        held = []
        page.route('**/api/rpc', lambda route: held.append(route) if 'task.submit' in (route.request.post_data or '') else route.continue_())
        page.get_by_role('textbox',name='Message',exact=True).fill('Shown before the Pi answers.')
        page.get_by_role('button',name='Send',exact=True).click()
        last = page.locator('#content > article.turn').last
        expect(last.locator('.bubble.user')).to_have_text('Shown before the Pi answers.')
        assert held and page.locator('#message').input_value() == ''
        held[0].continue_()
        page.unroute('**/api/rpc')
        page.locator('article.turn.sending').wait_for(state='detached')
        assert page.locator('article.turn', has_text='Shown before the Pi answers.').count() == 1
        # while it thinks: three dots; the reply then fades in where they were
        page.get_by_role('textbox',name='Message',exact=True).fill('Think slowly about this.')
        page.get_by_role('button',name='Send',exact=True).click()
        dots = page.locator('.bubble.typing').last
        dots.wait_for()
        assert dots.locator('i').count() == 3
        # what the task has used so far sits next to its current step
        page.locator('article.turn', has_text='Think slowly about this.').last.get_by_text('3 steps · $0.04',exact=False).wait_for()
        page.locator('article.turn', has_text='Think slowly about this.').last.screenshot(path=str(out/'typing.png'))
        page.locator('.bubble.typing').first.wait_for(state='detached')
        turn = page.locator('article.turn', has_text='Think slowly about this.').last
        assert turn.locator('.bubble.arrive').count() == 1
        page.get_by_role('button',name='Chats',exact=True).click()
        page.get_by_role('button',name='New side chat',exact=True).click()
        page.get_by_role('textbox',name='Title',exact=True).fill('Garden notes')
        page.get_by_role('button',name='Save',exact=True).click()
        page.get_by_text('Start a side chat',exact=True).wait_for()
        page.get_by_role('button',name='Chats',exact=True).click()
        # the side menu: pages, spaces, side chats, and Settings / search / new chat at the bottom
        for name in ['Feed', 'Ideas', 'Goals', 'Library', 'Create a space', 'Garden notes', 'Settings', 'New side chat']:
            page.locator('#dialog').get_by_role('button',name=name,exact=True).wait_for()
        page.locator('#dialog').get_by_role('searchbox',name='Search chats and spaces').fill('garden')
        assert page.locator('#dialog').get_by_role('button',name='Feed',exact=True).count() == 1
        page.screenshot(path=out / f'{width}-Menu.png')
        page.locator('#dialog').get_by_role('searchbox',name='Search chats and spaces').fill('')
        page.get_by_role('button',name='Main chat',exact=True).click()
        assert page.get_by_role('link',name='Open in Messages').get_attribute('href') == 'sms:+15550109999?body=On%20my%20way%2C%2010%20minutes.'
        page.get_by_role('button',name='Discard',exact=True).click()
        page.get_by_text('Text for Sam').wait_for(state='detached')
        page.get_by_text('Exact frozen payload',exact=True).first.click()
        page.get_by_text('"day": "Friday"',exact=False).wait_for()
        assert not page.get_by_role('button',name='Always allow',exact=True).count()
        page.get_by_role('button',name='Allow once',exact=True).click()
        page.get_by_text('The reminder is saved.',exact=True).wait_for()
        # Gmail with nothing to set up: Composio's sign-in, then by itself Google's Allow page
        gmail = page.locator('.approval',has=page.get_by_role('heading',name='Connect Gmail',exact=True))
        gmail.get_by_role('button',name='Connect',exact=True).click()
        page.get_by_text('Step 1 of 2',exact=True).wait_for()
        assert page.get_by_role('link',name='Sign in to Composio',exact=True).get_attribute('href') == 'https://dashboard.composio.dev/?cliKey=s1'
        assert not page.locator('#dialog input[type=password]').count(), 'no password field'
        page.get_by_text('it should be F00D42',exact=False).wait_for()
        page.get_by_role('link',name='Choose your Google account',exact=True).wait_for(timeout=15000)
        page.get_by_text('Step 2 of 2',exact=True).wait_for()
        assert page.get_by_role('link',name='Choose your Google account',exact=True).get_attribute('href') == 'https://connect.composio.dev/link/lk_1'
        page.screenshot(path=out / f'{width}-Gmail.png')
        page.keyboard.press('Escape')
        page.locator('#dialog').wait_for(state='hidden')
        gmail.get_by_role('button',name='Not now').click()
        page.get_by_role('heading',name='Connect Gmail',exact=True).wait_for(state='detached')
        # the agent asks to connect a service: one tap opens its sign-in page, Not now drops the card
        page.get_by_role('heading',name='Connect Demo notes',exact=True).wait_for()
        page.get_by_text('To read your workshop notes.',exact=True).wait_for()
        page.get_by_role('button',name='Connect',exact=True).click()
        assert page.get_by_role('link',name='Open sign-in page at example.invalid').get_attribute('href').startswith('https://example.invalid/authorize')
        page.screenshot(path=out / f'{width}-Connect.png')
        page.keyboard.press('Escape')
        page.locator('#dialog').wait_for(state='hidden')
        page.locator('.approval',has=page.get_by_role('heading',name='Connect Demo notes')).get_by_role('button',name='Not now').click()
        page.get_by_role('heading',name='Connect Demo notes',exact=True).wait_for(state='detached')
        page.get_by_label('forecast_demo',exact=True).fill('invented-value')
        page.get_by_role('button',name='Save and continue',exact=True).click()
        page.get_by_label('forecast_demo',exact=True).wait_for(state='detached')
        def open_settings(title):
            page.get_by_role('button',name='Settings',exact=True).click()
            page.locator('.menu-row',has_text=title).first.click()
            page.get_by_role('button',name='‹ Settings',exact=True).wait_for()
        # Settings is a short menu; each row opens its own page
        open_settings('Permissions')
        page.get_by_role('heading',name='forecast_demo',exact=True).wait_for()
        page.get_by_role('heading',name='weather_demo',exact=True).wait_for()
        assert not page.get_by_text('invented-value',exact=True).count()
        page.get_by_role('button',name='‹ Settings',exact=True).click()
        page.locator('.menu-row',has_text='Models').wait_for()
        open_settings('Models')
        page.get_by_text('AI Gateway: $17.23 left').wait_for()
        page.get_by_text('ChatGPT plan (Codex): 62% left').wait_for()
        page.get_by_text('In use now').wait_for()
        page.get_by_text('Smart mode is off').wait_for()
        page.get_by_text('Agreed with the watcher 9 of 10 times (90%)').wait_for()
        page.get_by_label('Decision model').locator('option',has_text='Liquid d1.2 · $0.02 per million').wait_for(state='attached')
        page.locator('#content').get_by_role('heading',name='Decider',exact=True).scroll_into_view_if_needed()
        page.screenshot(path=out / f'{width}-Decider.png')
        open_settings('Voice')
        page.get_by_text('Live calls through Fish Audio, Drama 3').wait_for()
        # pairing a phone: a short code and a QR, once
        open_settings('Phones')
        page.get_by_text('Pixel 9',exact=True).wait_for()
        page.get_by_role('button',name='Pair a phone',exact=True).click()
        page.get_by_role('heading',name='ABCDE-FGHJK',exact=True).wait_for()
        assert page.locator('#dialog .qr svg').count() == 1
        page.get_by_role('button',name='Close',exact=True).click()
        open_settings('Interruptions')
        page.get_by_text('Quiet from 10:00 PM to 8:00 AM').wait_for()
        page.get_by_text('At most 3 unasked messages a day. 2 waiting.').wait_for()
        # phone notifications: this device can turn them on, every kind can be switched, a test reaches the phones
        page.get_by_text('This device does not get notifications',exact=True).wait_for()
        page.get_by_role('button',name='Turn on for this device',exact=True).wait_for()
        page.get_by_text('Google (Chrome, Android) · Last one sent 1h ago').wait_for()
        page.get_by_label('Replies to your messages').uncheck()
        page.wait_for_timeout(200)
        assert page.evaluate("rpc('push.get').then(p => p.prefs.reply)") is False
        page.get_by_role('button',name='Send a test',exact=True).click()
        page.get_by_text('Sent to 1 device.',exact=True).wait_for()
        page.locator('#content').get_by_role('heading',name='Notifications',exact=True).scroll_into_view_if_needed()
        page.screenshot(path=out / f'{width}-Notifications.png', full_page=True)
        # effort limits: every one can be changed, with its default shown
        open_settings('Effort limits')
        own = page.get_by_label('Its own tool calls, before it must answer or hand off · default 5').first
        assert own.input_value() == '5'
        own.fill('8')
        page.get_by_role('button',name='Save',exact=True).click()
        page.get_by_label('Its own tool calls, before it must answer or hand off · default 5').first.wait_for()
        assert page.get_by_label('Its own tool calls, before it must answer or hand off · default 5').first.input_value() == '8'
        page.screenshot(path=out / f'{width}-Limits.png', full_page=True)
        page.get_by_role('button',name='Back to defaults',exact=True).click()
        page.wait_for_timeout(300)
        assert page.get_by_label('Its own tool calls, before it must answer or hand off · default 5').first.input_value() == '5'
        open_settings('Hooks')
        # a hook cannot be switched on before a test; the test shows what it would do
        hook = page.locator('.card',has=page.get_by_role('heading',name='door',exact=True))
        assert hook.get_by_role('button',name='Turn on',exact=True).is_disabled()
        hook.get_by_role('button',name='Test',exact=True).click()
        page.get_by_text('When on, this would wake the agent with: door',exact=True).wait_for()
        page.screenshot(path=out / f'{width}-Hook.png')
        page.get_by_role('button',name='Close',exact=True).click()
        page.locator('.card',has=page.get_by_role('heading',name='door',exact=True)).get_by_role('button',name='Turn on',exact=True).wait_for()
        assert page.locator('.card',has=page.get_by_role('heading',name='door',exact=True)).get_by_role('button',name='Turn on',exact=True).is_enabled()
        open_settings('Accounts')
        page.get_by_role('heading',name='Demo notes').wait_for()
        page.get_by_text('CHANGED, blocked until you review').wait_for(state='attached')
        # Outlook the same way, with Microsoft's page as the second step (under Available)
        page.get_by_role('button',name='Available',exact=True).click()
        page.locator('.app-tile',has_text='Outlook').click()
        page.get_by_role('heading',name='Connect Outlook (mail and calendar)',exact=True).wait_for()
        page.get_by_role('link',name='Choose your Microsoft account',exact=True).wait_for(timeout=15000)
        page.get_by_text('Pick your Microsoft account and press Accept.',exact=True).wait_for()
        page.screenshot(path=out / f'{width}-Outlook.png')
        page.keyboard.press('Escape')
        page.locator('#dialog').wait_for(state='hidden')
        page.get_by_role('button',name='Gmail with my own Google Cloud app',exact=True).click()
        page.get_by_label('Client ID').fill('abc')
        page.get_by_role('button',name='Continue',exact=True).click()
        assert page.get_by_role('link',name='Open sign-in page at example.invalid').get_attribute('rel') == 'noopener noreferrer'
        page.get_by_role('button',name='Close',exact=True).click()
        page.get_by_role('heading',name='Demo service').wait_for()
        page.locator('article.card',has_text='Demo service').get_by_text('Permissions').click()
        assert page.get_by_label('send note').input_value() == 'ask'
        page.get_by_role('button',name='Replace token',exact=True).click()
        page.get_by_label('Token',exact=True).fill('invented-token')
        page.get_by_role('button',name='Save',exact=True).click()
        page.get_by_role('dialog').wait_for(state='hidden')
        open_settings('Models')
        # pick a provider, then a model from its list: no typing
        page.locator('.item',has_text='Main agent (talks to you)').get_by_role('button',name='Change',exact=True).click()
        page.get_by_role('option',name='Gemini Neon').wait_for()
        page.get_by_text('$1 in / $4 out').wait_for()
        page.get_by_role('searchbox',name='Search models').fill('deep')
        assert page.get_by_role('option',name='Gemini Neon').count() == 0
        page.get_by_role('option',name='DeepSeek Flash').click()
        page.get_by_text('Chosen: deepseek/flash').wait_for()
        # thinking: only the levels this model offers; speed: the provider's choices
        assert [o.inner_text() for o in page.get_by_label('Thinking').locator('option').all()] == ['Model default', 'Low', 'Medium', 'High']
        page.get_by_label('Thinking').select_option('medium')
        page.get_by_label('Speed').locator('option', has_text='Fastest output').wait_for(state='attached')
        page.screenshot(path=out / f'{width}-Models.png')
        page.locator('.provider-tabs').get_by_role('button',name='ChatGPT plan (not set up)').click()
        page.get_by_role('button',name='Sign in with ChatGPT',exact=True).wait_for()
        page.locator('.provider-tabs').get_by_role('button',name='Vercel AI Gateway').click()
        page.get_by_role('option',name='DeepSeek Flash').click()
        page.get_by_role('button',name='Use this model',exact=True).click()
        page.get_by_role('dialog').wait_for(state='hidden')
        page.get_by_role('button',name='Search',exact=True).click()
        page.get_by_role('searchbox').fill('workshop')
        page.locator('#content').get_by_role('button',name='Search',exact=True).click()
        page.get_by_role('heading', name='Messages',exact=True).wait_for()
        page.close()
    # a paired phone: only its saved key, no token in the address; the app opens, not the pairing screen
    phone = browser.new_page(viewport={'width':390,'height':844})
    phone.on('pageerror', lambda e: errors.append(str(e)))
    phone.add_init_script("localStorage.setItem('piagent-device-key', 'ui-mock')")
    phone.goto('http://127.0.0.1:47803/')
    phone.locator('#app').wait_for(state='visible')
    assert phone.get_by_text('Pair this phone').count() == 0
    # the welcome setup (Settings > Welcome setup): name, how it talks, what it knows; skipping the rest still finishes
    phone.locator('#settings').click()
    phone.locator('.menu-row', has_text='Welcome setup').click()
    phone.get_by_role('button', name='Start the welcome setup', exact=True).click()
    setup = phone.locator('#setup')
    setup.get_by_role('button', name="Let's go").click()
    setup.get_by_label('What should I be called?').fill('Orchard')
    with phone.expect_request(lambda r: r.post_data and '"profile.style"' in r.post_data) as styled:
        # each screen draws after its data loads: wait for its dot to light before moving on
        for step in range(1, 7):
            setup.locator('.setup-dots i').nth(step).and_(setup.locator('.setup-dots i.on')).wait_for()
            setup.get_by_role('button', name='Next' if step == 1 else 'Skip').click()
        setup.get_by_role('button', name='Start chatting').click()
    assert '- Lead with the answer, then the details.' in styled.value.post_data
    setup.wait_for(state='detached')
    phone.close()
    browser.close()
print(out)
print('Console errors:', errors)
assert not errors


