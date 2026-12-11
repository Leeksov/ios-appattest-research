# Launches nothing; waits for <proc> to appear and attaches agents. usage: attach_when_up.py <seconds> <proc>=<a.js>[,<b.js>] ...
import frida, json, time, os, sys
dev = frida.get_device_manager().add_remote_device(os.environ.get('DEV', '127.0.0.1'))
plan = {a.split('=')[0]: a.split('=')[1].split(',') for a in sys.argv[2:]}
outs = {p: open(f'gate_{p}.jsonl', 'a') for p in plan}; done = set(); sess = []
end = time.time() + int(sys.argv[1])
while time.time() < end:
    for p in dev.enumerate_processes():
        if p.name in plan and p.pid not in done:
            done.add(p.pid)
            for b in plan[p.name]:
                s = dev.attach(p.pid); sc = s.create_script(open(b).read())
                sc.on('message', lambda m, d, n=p.name, bb=b, pid=p.pid: (outs[n].write(json.dumps(dict(m.get('payload', m) if isinstance(m.get('payload', m), dict) else {'raw': m}, _agent=bb, _pid=pid)) + '\n'), outs[n].flush()))
                sc.load(); sess.append(s)
            print('attached', p.name, p.pid, flush=True)
    time.sleep(0.3)
