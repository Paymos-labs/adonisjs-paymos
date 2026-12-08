import { dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

/**
 * Absolute path to the `@paymos/adonisjs` stubs directory.
 */
export const stubsRoot = dirname(fileURLToPath(import.meta.url))
