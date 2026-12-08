'use strict'

// Runs in the release workflow after `napi create-npm-dirs`.
//
// napi copies the main package's description and keywords into all 8
// platform packages, so npm search shows 9 identical-looking results. This
// gives each platform package its own description, no keywords (so searches
// surface only the main package) and a README that points to the package
// users should install.

const fs = require('node:fs')
const path = require('node:path')

const npmDir = path.join(__dirname, '..', 'npm')
const mainPackage = require('../package.json').name

const platformNames = {
  'darwin-arm64': 'macOS (Apple Silicon)',
  'darwin-x64': 'macOS (Intel)',
  'linux-x64-gnu': 'Linux x64 (glibc)',
  'linux-x64-musl': 'Linux x64 (musl, e.g. Alpine)',
  'linux-arm64-gnu': 'Linux arm64 (glibc)',
  'linux-arm64-musl': 'Linux arm64 (musl, e.g. Alpine)',
  'win32-x64-msvc': 'Windows x64',
  'win32-arm64-msvc': 'Windows arm64',
}

for (const dir of fs.readdirSync(npmDir)) {
  const packageJsonPath = path.join(npmDir, dir, 'package.json')
  if (!fs.existsSync(packageJsonPath)) continue

  const platform = platformNames[dir] ?? dir
  const pkg = JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'))

  pkg.description = `${platform} binary for ${mainPackage}. Don't install this directly: install ${mainPackage}, which picks the right binary automatically.`
  delete pkg.keywords
  fs.writeFileSync(packageJsonPath, `${JSON.stringify(pkg, null, 2)}\n`)

  fs.writeFileSync(
    path.join(npmDir, dir, 'README.md'),
    `# ${pkg.name}\n\nThe ${platform} binary for [\`${mainPackage}\`](https://www.npmjs.com/package/${mainPackage}).\n\n` +
      `**Don't install this package directly.** Install \`${mainPackage}\` instead; npm downloads the right binary for your platform automatically.\n`,
  )
  console.log(`labelled ${pkg.name}: ${platform}`)
}
