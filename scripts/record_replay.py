"""Record a real session of the cyber range (WebSocket stream + REST answers) for the offline replay.
Usage: python record_replay.py OUTDIR   (server must be running on 127.0.0.1:8000, freshly reset)
Writes index.js and segment_<ID>.js in the format docs/assets/replay.js loads; copy them to docs/replay/."""
import asyncio, json, sys, time, os
import httpx, websockets

OUT = sys.argv[1]
BASE = 'http://127.0.0.1:8000'
REST_GAP = 6.0     # seconds of normal operation recorded after each scenario
msgs = []          # (t, raw message dict)
marks = []         # segment boundaries


async def reader(ws):
    async for raw in ws:
        msgs.append((time.time(), json.loads(raw)))


async def main():
    os.makedirs(OUT, exist_ok=True)
    async with httpx.AsyncClient(base_url=BASE, timeout=30) as c, websockets.connect('ws://127.0.0.1:8000/ws', max_size=None) as ws:
        task = asyncio.create_task(reader(ws))
        scen = (await c.get('/api/scenarios')).json()
        json.dump(scen, open(f'{OUT}/scenarios.json', 'w'))
        t0 = time.time()
        await asyncio.sleep(15)                                  # baseline at rest
        segs = [{'id': 'REST', 't0': t0, 't1': time.time(),
                 'audit': (await c.get('/api/audit?limit=80')).json(),
                 'verify': (await c.get('/api/audit/verify')).json()}]
        for s in scen:
            sid = s['id']
            ts = time.time()
            r = await c.post(f'/api/scenarios/{sid}/run', json={})
            r.raise_for_status()
            while True:
                await asyncio.sleep(0.5)
                st = (await c.get(f'/api/scenarios/{sid}')).json()
                if st.get('status') != 'running':
                    break
            await asyncio.sleep(REST_GAP)
            segs.append({'id': sid, 't0': ts, 't1': time.time(), 'status': st['status'],
                         'audit': (await c.get('/api/audit?limit=80')).json(),
                         'verify': (await c.get('/api/audit/verify')).json()})
            print(sid, st['status'], round(time.time() - ts, 1), 's', flush=True)
        task.cancel()
    # split messages into segments; each segment starts with a 'hello'-equivalent (last state before t0)
    hello = next(m for _, m in msgs if m.get('kind') == 'hello')
    index = []
    for seg in segs:
        part = [(t, m) for t, m in msgs if seg['t0'] <= t < seg['t1']]
        last_state = None
        for t, m in msgs:
            if t >= seg['t0']:
                break
            if m.get('kind') in ('state', 'hello'):
                last_state = m.get('state')
        data = {'id': seg['id'], 'start': seg['t0'], 'end': seg['t1'],
                'initial_state': last_state or hello['state'],
                'messages': [[round(t - seg['t0'], 3), m] for t, m in part],
                'audit': seg['audit'], 'verify': seg['verify']}
        fn = f"segment_{seg['id']}.js"
        with open(f'{OUT}/{fn}', 'w') as f:
            f.write('(window.REPLAY_SEGMENTS=window.REPLAY_SEGMENTS||{})[' + json.dumps(seg['id']) + ']='
                    + json.dumps(data, separators=(',', ':')) + ';\n')
        index.append({'id': seg['id'], 'file': fn, 'duration': round(seg['t1'] - seg['t0'], 1),
                      'status': seg.get('status', ''), 'messages': len(part)})
    idx = {'recorded': time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(t0)), 'topology': hello['topology'],
           'segments': index, 'scenarios': scen}
    with open(f'{OUT}/index.js', 'w') as f:
        f.write('window.REPLAY_INDEX=' + json.dumps(idx, separators=(',', ':')) + ';\n')
    print('messages', len(msgs))


asyncio.run(main())
