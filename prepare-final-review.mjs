import {readFileSync,writeFileSync} from 'node:fs';
import path from 'node:path';
const [root,mode]=process.argv.slice(2);
function replace(file,old,next){const p=path.join(root,file);const before=readFileSync(p,'utf8');if(before.split(old).length!==2)throw Error('ambiguous anchor '+file);writeFileSync(p,before.replace(old,next));}
if(mode==='tests'){
  replace('tests/core/github-action.test.ts', 'invocations: [{ executionSuccessful: true }]', 'invocations: [{ executionSuccessful: true }, { executionSuccessful: false }]');
  replace('tests/core/github-action.test.ts', 'expect(candidate.runs[0].invocations[0]).toMatchObject({\n        executionSuccessful: false,', 'expect(candidate.runs[0].invocations[1]).toMatchObject({ executionSuccessful: false, properties: { githubLocationlessResultsOmitted: 1 } });\n      expect(candidate.runs[0].invocations[0]).toMatchObject({\n        executionSuccessful: true,');
  replace('tests/core/vex.test.ts', "describe('CycloneDX and OpenVEX integration', () => {", "describe('CycloneDX and OpenVEX integration', () => {\n  it('exports bounded valid aliases and can import and sign the result', () => {\n    const finding = vulnerabilityFinding();\n    finding.metadata = { ...finding.metadata, aliases: ['', 'x'.repeat(513), 'CVE-2026-12345', ...Array.from({length: 1002}, (_, i) => 'GHSA-fixture-' + String(i).padStart(4, '0'))] };\n    const doc = exportOpenVex([finding], {author: 'Fixture', timestamp: '2026-11-06T12:00:00.000Z'});\n    const parsed = parseVexDocument(doc, 'openvex');\n    expect(parsed[0]?.vulnerabilityAliases).toHaveLength(1000);\n    expect(parsed[0]?.vulnerabilityAliases).toContain('CVE-2026-12345');\n    expect(parsed[0]?.vulnerabilityAliases?.every(a => a.length > 0 && a.length <= 512)).toBe(true);\n    const key = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();\n    expect(() => signVexDocument(doc, 'openvex', key, 'fixture')).not.toThrow();\n  });");
  replace('tests/core/pr-scan.test.ts', "describe('pull request changed-file security scan', () => {", "describe('pull request changed-file security scan', () => {\n  it('preserves repeated execution occurrences and detects automatic risk escalation', async () => {\n    const root = await createRepo();\n    await mkdir(path.join(root, '.vscode'));\n    const task = (label: string, runOn: string) => ({ label, command: 'node -e \"eval(atob(encoded))\"', runOptions: { runOn } });\n    const commitTasks = async (tasks: ReturnType<typeof task>[]) => {\n      await writeFile(path.join(root, '.vscode/tasks.json'), JSON.stringify({tasks}));\n      git(root, 'add', '--all');\n      git(root, 'commit', '-qm', 'inert tasks fixture');\n      return git(root, 'rev-parse', 'HEAD');\n    };\n    const base = await commitTasks([task('one', 'default')]);\n    const repeated = await commitTasks([task('one', 'default'), task('two', 'default')]);\n    const duplicate = await scanPullRequestDiff(root, base, repeated);\n    expect(duplicate.executionGraph?.state).toBe('complete');\n    expect(duplicate.executionGraph?.headFindings.filter(f => f.ruleId === 'TLP-MAL-001')).toHaveLength(2);\n    expect(duplicate.introduced.filter(f => f.ruleId === 'TLP-MAL-001')).toHaveLength(1);\n    const escalated = await commitTasks([task('one', 'folderOpen'), task('two', 'default')]);\n    const risk = await scanPullRequestDiff(root, repeated, escalated);\n    expect(risk.introduced.filter(f => f.ruleId === 'TLP-MAL-001')).toEqual([expect.objectContaining({severity: 'high'})]);\n    expect(risk.fixed.filter(f => f.ruleId === 'TLP-MAL-001')).toHaveLength(0);\n    const downgrade = await scanPullRequestDiff(root, escalated, repeated);\n    expect(downgrade.introduced.filter(f => f.ruleId === 'TLP-MAL-001')).toHaveLength(0);\n  });");
}else if(mode==='source'){
  replace('scripts/prepare-github-sarif.mjs','      invocation.executionSuccessful = false;\n','      // Preserve the actual analysis outcome; upload coverage is recorded separately.\n');
  replace('docs/GITHUB-ACTION.md','the upload reports the omitted count and sets executionSuccessful to false when any are omitted.','the upload reports the omitted count and preserves the original invocation executionSuccessful value. Omitting a locationless finding is an upload limitation, not an analysis execution failure.');
  replace('src/core/vex.ts','aliases: vulnerabilityIds.filter((id) => id !== vulnerabilityId)','aliases: vulnerabilityIds.filter((id) => id !== vulnerabilityId && id.length > 0 && id.length <= 512).slice(0, 1000)');
  const file='src/core/diff/pr-scan.ts';
  replace(file,"  let executionGraph: PrScanResult['executionGraph'];","  const executionIntroduced: Finding[] = [];\n  const executionFixed: Finding[] = [];\n  let executionUnchanged = 0;\n  let executionGraph: PrScanResult['executionGraph'];");
  replace(file,"        for (const finding of before.findings)\n          baseline.set('malicious\\0' + finding.id, finding);\n        for (const finding of after.findings)\n          current.set('malicious\\0' + finding.id, finding);",`        // Equal IDs identify a trace, not a unique entrypoint occurrence.
        // Match exact risk buckets first, then pair remaining occurrences in
        // descending risk order; newly added or escalated occurrences gate.
        const risk = (f: Finding): number =>
          (['info', 'low', 'medium', 'high', 'critical'].indexOf(f.severity) * 6) +
          (['low', 'medium', 'high'].indexOf(f.confidence) * 2) +
          Number(f.metadata?.automatic === true);
        const group = (findings: readonly Finding[]) => {
          const groups = new Map<string, Map<number, Finding[]>>();
          for (const finding of findings) {
            const buckets = groups.get(finding.id) ?? new Map<number, Finding[]>();
            const rank = risk(finding);
            const bucket = buckets.get(rank) ?? [];
            bucket.push(finding);
            buckets.set(rank, bucket);
            groups.set(finding.id, buckets);
          }
          return groups;
        };
        const oldGroups = group(before.findings);
        const newGroups = group(after.findings);
        for (const id of new Set([...oldGroups.keys(), ...newGroups.keys()])) {
          const old = oldGroups.get(id) ?? new Map<number, Finding[]>();
          const next = newGroups.get(id) ?? new Map<number, Finding[]>();
          const unmatchedBefore: Finding[] = [];
          const unmatchedAfter: Finding[] = [];
          for (const rank of [...new Set([...old.keys(), ...next.keys()])].sort((a, b) => b - a)) {
            const previous = old.get(rank) ?? [];
            const latest = next.get(rank) ?? [];
            const common = Math.min(previous.length, latest.length);
            executionUnchanged += common;
            unmatchedBefore.push(...previous.slice(common));
            unmatchedAfter.push(...latest.slice(common));
          }
          const paired = Math.min(unmatchedBefore.length, unmatchedAfter.length);
          for (let index = 0; index < paired; index++) {
            const previous = unmatchedBefore[index];
            const latest = unmatchedAfter[index];
            if (!previous || !latest) throw new Error('Invalid occurrence comparison.');
            if (risk(latest) > risk(previous)) executionIntroduced.push(latest);
            else executionUnchanged++;
          }
          executionFixed.push(...unmatchedBefore.slice(paired));
          executionIntroduced.push(...unmatchedAfter.slice(paired));
        }`);
  replace(file,"  const unchangedCount = [...current.keys()].filter((key) =>\n    baseline.has(key)\n  ).length;","  introduced.push(...executionIntroduced);\n  fixed.push(...executionFixed);\n  const unchangedCount = [...current.keys()].filter((key) =>\n    baseline.has(key)\n  ).length + executionUnchanged;");
}else throw Error('unknown mode');
