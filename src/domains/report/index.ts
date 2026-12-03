import type { AnyCommand } from '../../core/types.ts';
import { commands as admins } from './admins.ts';
import { commands as licenses } from './licenses.ts';
import { commands as mfa } from './mfa.ts';
import { commands as sharing } from './sharing.ts';
import { commands as stale } from './stale.ts';

export const commands: AnyCommand[] = [...stale, ...licenses, ...mfa, ...admins, ...sharing];
