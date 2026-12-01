/**
 * Authorization checks for Socket.IO events.
 *
 * These mirror the checks the equivalent pages and API routes already make,
 * so the socket path grants no more than the HTTP path:
 *
 * - Playing an experience (tool calls, agent delegation): the same rule as
 *   `/play/[id]` — PLAY_EXPERIENCE permission, experience owner, or a member
 *   of an active class for the experience (`canAccessExperience`).
 * - Running admin agents (`agent.run`, used by the analytics panel): the same
 *   rule as `/api/analytics/*` — permission to manage classes for the
 *   experience (`canManageClasses`).
 *
 * The user email passed in must come from the authenticated handshake
 * (`socket.data.userEmail`), never from client-supplied event fields.
 */

import { Permission } from '@/config/auth';
import { hasMergedPermission } from '@/config/user-storage';
import { canAccessExperience, canManageClasses } from '@/app/lib/classAuth';
import { EXPERIENCE_ID_RE } from '@/app/server-actions/_validation';
import { createModuleLogger } from '@/lib/logger';

const logger = createModuleLogger('socket-authz');

export function isValidExperienceId(experienceId: unknown): experienceId is string {
  return typeof experienceId === 'string' && EXPERIENCE_ID_RE.test(experienceId);
}

/** Whether the user may play (use tools / delegate agents in) an experience. */
export async function canPlayExperience(
  userEmail: string | undefined,
  experienceId: unknown,
): Promise<boolean> {
  if (!userEmail || !isValidExperienceId(experienceId)) return false;
  try {
    const hasPlayPermission = hasMergedPermission(userEmail, Permission.PLAY_EXPERIENCE);
    const result = await canAccessExperience(experienceId, userEmail, hasPlayPermission);
    return result.canAccess;
  } catch (err) {
    logger.error({ err, experienceId }, 'canPlayExperience check failed');
    return false;
  }
}

/** Whether the user may run admin/analytics agents for an experience. */
export async function canRunAdminAgent(
  userEmail: string | undefined,
  experienceId: unknown,
): Promise<boolean> {
  if (!userEmail || !isValidExperienceId(experienceId)) return false;
  try {
    return await canManageClasses(experienceId, userEmail);
  } catch (err) {
    logger.error({ err, experienceId }, 'canRunAdminAgent check failed');
    return false;
  }
}

const ACCESS_CACHE_TTL_MS = 5 * 60 * 1000;

/**
 * Per-socket cache of successful play-access checks, so frequent tool calls
 * don't re-read class/experience files from storage every time. Only
 * successful checks are cached, and only for a few minutes, so revoked access
 * takes effect quickly.
 */
export function createExperienceAccessChecker(
  getUserEmail: () => string | undefined,
  check: typeof canPlayExperience = canPlayExperience,
  now: () => number = Date.now,
) {
  const allowedUntil = new Map<string, number>();

  return async (experienceId: unknown): Promise<boolean> => {
    if (!isValidExperienceId(experienceId)) return false;
    const cached = allowedUntil.get(experienceId);
    if (cached !== undefined && cached > now()) return true;

    const allowed = await check(getUserEmail(), experienceId);
    if (allowed) {
      allowedUntil.set(experienceId, now() + ACCESS_CACHE_TTL_MS);
    } else {
      allowedUntil.delete(experienceId);
    }
    return allowed;
  };
}
