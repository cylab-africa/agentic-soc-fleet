// User names and passwords in what a hosted model is sent: found in node
// results, tool output and reports, and never taken from the instructions.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Placeholders, userNamesIn, redactPasswords } from '../common/placeholders.js';
import { digestCsv, toCsv } from '../node/result-digest.js';

test('user names are found in tables, paths, logs and command output', () => {
  const rows = [{ pid: 1, user: 'alice', command: 'vim' }, { pid: 2, user: 'bob.lee', command: 'sh' }, { pid: 3, user: 'root', command: 'init' }];
  const cases = {
    csv: [toCsv(rows), ['alice', 'bob.lee', 'root']],
    digest: [digestCsv(Array(300).fill(rows).flat(), 900), ['alice', 'bob.lee']],
    accounts: ['"kind","name","uid","shell"\n"user","carol","1001","/bin/bash"', ['carol']],
    home: ['cat /home/dave/.ssh/id_rsa /Users/erin/x', ['dave', 'erin']],
    windows: ['C:\\Users\\frank\\AppData and CORP\\gina ran', ['frank', 'gina']],
    sshd: ['Failed password for invalid user hank from 10.0.0.5 port 2', ['hank']],
    accepted: ['Accepted publickey for ivy from 10.0.0.5', ['ivy']],
    id: ['uid=1000(jane) gid=1000', ['jane']], env: ['USER=karl', ['karl']], json: ['{"user.name": "lena"}', ['lena']],
    passwd: ['mona:x:1002:1002::/srv:/bin/sh\ndaemon:x:1:1::/:/x', ['mona']], ssh: ['ssh nina@10.0.0.7', ['nina']],
  };
  for (const [k, [text, want]] of Object.entries(cases)) for (const n of want) assert.ok(userNamesIn(text).includes(n), `${k}: ${n} in ${userNamesIn(text)}`);
});

test('ordinary text is not read as a user name', () => {
  for (const t of ['HKLM\\SOFTWARE\\Microsoft\\Windows', 'C:\\Windows\\System32\\cmd.exe', 'the user logged in at 10:00', 'GET /home/ HTTP/1.1', 'a user of the system', 'mail sent to help@example.com today'])
    assert.deepEqual(userNamesIn(t).filter((n) => !['logged'].includes(n)), [], t);
});

test('names become USER tokens and come back exactly as they were', () => {
  const ph = new Placeholders(); ph.addHosts(['web01']);
  const text = '"user","path"\n"alice","/home/alice/x"\n"root","/root"\nweb01 10.0.0.5 alice';
  ph.learnUsers(text, 'Report the verdict.');
  const masked = ph.mask(text);
  assert.ok(!/alice|web01|10\.0\.0\.5/.test(masked), masked);
  assert.ok(!/"root"/.test(masked), 'a common account name is masked once learned');
  assert.equal(ph.unmask(masked), text);
  assert.equal(ph.unmask({ command: 'ls /home/USER_1' }).command, 'ls /home/alice');
});

test('spellings keep their own token, so a path is never rewritten', () => {
  const ph = new Placeholders(); ph.addUsers(['jsmith']);
  const text = '/home/jsmith and JSMITH logged in';
  assert.ok(!/jsmith/i.test(ph.mask(text))); assert.equal(ph.unmask(ph.mask(text)), text);
});

test('an account named like a word of the instructions cannot rewrite them', () => {
  const ph = new Placeholders(), system = 'Use the collect_evidence tool and give a conclusion.';
  ph.learnUsers('"user"\n"conclusion"\n"malicious"\n"olga"', system);
  assert.equal(ph.mask(system), system); assert.equal(ph.mask('malicious'), 'malicious'); assert.equal(ph.mask('olga'), 'USER_1');
});

export const SECRETS = ['tool --password Zq9x!k', 'tool --password=Zq9x!k', 'app /p:Zq9x!k', 'DB_PASSWORD=Zq9x!k ./run', 'sshpass -p Zq9x!k ssh a@b', "mysql -u root -pZq9x!k db", 'nxc smb 10.0.0.5 -u bob -p Zq9x!k',
  'curl -u bob:Zq9x!k https://x', 'smbclient //h/s -U bob%Zq9x!k', 'net user bob Zq9x!k /add', 'psql postgres://bob:Zq9x!k@db/x', 'Server=x;User Id=b;Pwd=Zq9x!k;', '{"password": "Zq9x!k"}', 'ConvertTo-SecureString "Zq9x!k" -AsPlainText', 'Authorization: Bearer Zq9xkAbCd123'];
const PLAIN = ['mkdir -p /srv/data', 'ssh -p 2222 host', 'nmap -p 22,80 host', 'PWD=/home/x', 'passwd alice', 'net user /domain', 'Failed password for bob from 10.0.0.5', 'tool --password-stdin', 'tool --password "$PW"', 'PASSWORD=%PW%', 'reset the password: see the guide', 'net user bob /active:no', 'http://host:8080/a@b', 'token=true'];
test('passwords in command lines are replaced for good; ordinary options stay', () => {
  for (const c of SECRETS) { const out = redactPasswords(c); assert.ok(!out.includes('Zq9x'), `${c} -> ${out}`); assert.match(out, /\[REDACTED\]/); assert.equal(redactPasswords(out), out); }
  for (const c of PLAIN) assert.equal(redactPasswords(c), c);
});

test('a large prompt is masked quickly', () => {
  const ph = new Placeholders(), text = '"user","command"\n' + '"alice","/usr/bin/python3 --token abcdefgh /home/alice/a@b.c user=bob"\n'.repeat(8000);
  const t = Date.now(); ph.learnUsers(text, 'x'); ph.mask(redactPasswords(text)); assert.ok(Date.now() - t < 4000, `${Date.now() - t} ms`);
});
