const fs = require('fs');
const path = require('path');

function readFiles(directory) {
  return fs.readdirSync(directory, {withFileTypes: true}).flatMap((entry) => {
    const filePath = path.join(directory, entry.name);
    if (entry.isDirectory()) return readFiles(filePath);
    return /\.(md|mdx)$/.test(entry.name) ? [filePath] : [];
  });
}

function metadata(source, filePath, docsPath) {
  const frontmatterMatch = source.match(/^---\n([\s\S]*?)\n---\n/);
  const frontmatter = frontmatterMatch ? frontmatterMatch[1] : '';
  const body = frontmatterMatch ? source.slice(frontmatterMatch[0].length) : source;
  const titleMatch = frontmatter.match(/^title:\s*["']?(.+?)["']?\s*$/m);
  const descriptionMatch = frontmatter.match(/^description:\s*["']?(.+?)["']?\s*$/m);
  const headingMatch = body.match(/^#\s+(.+)$/m);
  const relative = path.relative(docsPath, filePath).replace(/\\/g, '/');
  const route = relative.replace(/\.(md|mdx)$/, '').replace(/\/index$/, '');

  return {
    title: titleMatch?.[1] || headingMatch?.[1] || route,
    description: descriptionMatch?.[1] || '',
    route: route === 'intro' ? '/' : `/${route}`,
    headings: [...body.matchAll(/^#{2,3}\s+(.+)$/gm)].map((match) => match[1]),
    terms: body
      .replace(/```[\s\S]*?```/g, ' ')
      .replace(/<[^>]+>/g, ' ')
      .replace(/[#*`[\]()>_=-]/g, ' ')
      .replace(/\s+/g, ' ')
      .slice(0, 5000)
  };
}

module.exports = function searchIndexPlugin(context) {
  const docsPath = path.join(context.siteDir, 'docs');

  return {
    name: 'ammit-local-search-index',
    async postBuild({outDir}) {
      const entries = readFiles(docsPath)
        .map((filePath) => metadata(fs.readFileSync(filePath, 'utf8'), filePath, docsPath))
        .sort((a, b) => a.title.localeCompare(b.title));

      fs.writeFileSync(path.join(outDir, 'search-index.json'), JSON.stringify(entries));
    }
  };
};
