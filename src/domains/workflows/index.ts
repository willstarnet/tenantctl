import type { AnyCommand } from '../../core/types.ts';
import { commands as compare } from './compare.ts';
import { commands as onboard } from './onboard.ts';
import { commands as whatif } from './whatif.ts';

export const commands: AnyCommand[] = [...compare, ...whatif, ...onboard];
