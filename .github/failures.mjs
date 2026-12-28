// A test reporter for GitHub: puts every failed test on the page of the run, so nobody has to search the log.
const clean = (text) => text.replaceAll('%', '%25').replaceAll('\r', '').replaceAll('\n', '%0A');

export default async function* failures(events) {
  const found = [];
  for await (const { type, data } of events) {
    if (type !== 'test:fail' || data.details?.error?.failureType === 'subtestsFailed') continue;
    const error = data.details?.error;
    const cause = error?.cause ?? error;
    found.push(`${data.file ?? ''}:${data.line ?? ''} ${data.name}\n${cause?.stack ?? cause}`.slice(0, 3000));
  }
  // GitHub shows 10 notes per step, so the last one holds whatever is left.
  for (const text of found.length > 9 ? [...found.slice(0, 8), found.slice(8).join('\n\n')] : found) yield `::error title=Failed test::${clean(text)}\n`;
}
