import { copyFile, mkdir, readdir } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const assetsDir = join(root, 'dist', 'assets')

const legacyJs = [
  'index-JooPzz8g.js',
  'index-DzIxZFwr.js',
  'index-DHMh3Iph.js',
  'index-DR0up849.js',
  'index-BwpBI65u.js',
  'index-BNRWtWjt.js',
  'index-BltA3YLJ.js',
]

const legacyCss = [
  'index-yy3ZfnN0.css',
  'index-gI20bLYJ.css',
  'index-DI8-uscz.css',
  'index-BVG7ux4o.css',
  'index-Dd0rANKy.css',
]

async function copyLegacyAssets() {
  await mkdir(assetsDir, { recursive: true })
  const files = await readdir(assetsDir)
  const jsSource = files.includes('app.js') ? 'app.js' : files.find((file) => file.endsWith('.js'))
  const cssSource = files.includes('app.css') ? 'app.css' : files.find((file) => file.endsWith('.css'))

  if (!jsSource || !cssSource) {
    throw new Error('Could not find built app.js/app.css assets to copy')
  }

  await Promise.all([
    ...legacyJs.map((file) => copyFile(join(assetsDir, jsSource), join(assetsDir, file))),
    ...legacyCss.map((file) => copyFile(join(assetsDir, cssSource), join(assetsDir, file))),
  ])
}

await copyLegacyAssets()
