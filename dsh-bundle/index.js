import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const SKILL_FILE = fileURLToPath(new URL('../SKILL.md', import.meta.url))
const FRONTMATTER = /^---\r?\n[\s\S]*?\r?\n---\r?\n/
const FALLBACK = {
  name: 'ssh-workspace',
  description:
    'Operate remote Linux hosts through the local SSH Workspace stdio MCP, with one terminal shared by the human and the agent.',
}

export const inject = ['skills']

function frontmatterField(text, key) {
  const match = new RegExp('^' + key + ':\\s*(.+)$', 'm').exec(text)
  return match ? match[1].trim().replace(/^['"]|['"]$/g, '') : undefined
}

export function apply(ctx) {
  let raw
  try {
    raw = readFileSync(SKILL_FILE, 'utf8')
  } catch (error) {
    ctx.logger?.warn?.(`ssh-workspace: cannot read ${SKILL_FILE}: ${error.message}`)
    return
  }

  const content = raw.replace(FRONTMATTER, '').trim()
  if (!content) {
    ctx.logger?.warn?.(`ssh-workspace: ${SKILL_FILE} has an empty body`)
    return
  }

  const dispose = ctx.skills.register({
    name: frontmatterField(raw, 'name') ?? FALLBACK.name,
    description: frontmatterField(raw, 'description') ?? FALLBACK.description,
    content,
    metadata: { file: SKILL_FILE },
  })
  ctx.effect(() => dispose)
}
