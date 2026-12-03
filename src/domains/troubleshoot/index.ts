import type { AnyCommand } from '../../core/types.ts';
import { commands as app } from './app.ts';
import { commands as appInstall } from './appInstall.ts';
import { commands as device } from './device.ts';
import { commands as enrollment } from './enrollment.ts';
import { commands as group } from './group.ts';
import { commands as license } from './license.ts';
import { commands as mail } from './mail.ts';
import { commands as teams } from './teams.ts';
import { commands as tenant } from './tenant.ts';
import { commands as user } from './user.ts';

export const commands: AnyCommand[] = [
  ...user,
  ...device,
  ...mail,
  ...tenant,
  ...teams,
  ...app,
  ...enrollment,
  ...appInstall,
  ...license,
  ...group,
];
