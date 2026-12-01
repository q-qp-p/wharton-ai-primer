/**
 * @jest-environment node
 */

jest.mock('@/app/lib/classAuth', () => ({
  canAccessExperience: jest.fn(),
  canManageClasses: jest.fn(),
}));
jest.mock('@/config/user-storage', () => ({
  hasMergedPermission: jest.fn(),
}));

import { canAccessExperience, canManageClasses } from '@/app/lib/classAuth';
import { hasMergedPermission } from '@/config/user-storage';
import { Permission } from '@/config/auth';
import {
  canPlayExperience,
  canRunAdminAgent,
  createExperienceAccessChecker,
  isValidExperienceId,
} from '../socketAuthorization';

const mockCanAccess = canAccessExperience as jest.MockedFunction<typeof canAccessExperience>;
const mockCanManage = canManageClasses as jest.MockedFunction<typeof canManageClasses>;
const mockHasPermission = hasMergedPermission as jest.MockedFunction<typeof hasMergedPermission>;

beforeEach(() => {
  jest.resetAllMocks();
});

describe('isValidExperienceId', () => {
  it.each(['exp_123', 'my-experience', 'A1'])('accepts %s', (id) => {
    expect(isValidExperienceId(id)).toBe(true);
  });

  it.each([undefined, null, '', '../etc', 'a/b', 'a b', 123, {}])('rejects %p', (id) => {
    expect(isValidExperienceId(id)).toBe(false);
  });
});

describe('canPlayExperience', () => {
  it('uses the same rule as the play page (PLAY_EXPERIENCE, owner, or class member)', async () => {
    mockHasPermission.mockReturnValue(false);
    mockCanAccess.mockResolvedValue({ canAccess: true, reason: 'class' });

    await expect(canPlayExperience('student@example.edu', 'exp_1')).resolves.toBe(true);
    expect(mockHasPermission).toHaveBeenCalledWith('student@example.edu', Permission.PLAY_EXPERIENCE);
    expect(mockCanAccess).toHaveBeenCalledWith('exp_1', 'student@example.edu', false);
  });

  it('denies users without access', async () => {
    mockHasPermission.mockReturnValue(false);
    mockCanAccess.mockResolvedValue({ canAccess: false, reason: 'none' });
    await expect(canPlayExperience('outsider@gmail.com', 'exp_1')).resolves.toBe(false);
  });

  it('denies when there is no signed-in user, without touching storage', async () => {
    await expect(canPlayExperience(undefined, 'exp_1')).resolves.toBe(false);
    expect(mockCanAccess).not.toHaveBeenCalled();
  });

  it('denies malformed experience ids, without touching storage', async () => {
    await expect(canPlayExperience('admin@example.edu', '../../secrets')).resolves.toBe(false);
    expect(mockCanAccess).not.toHaveBeenCalled();
  });

  it('fails closed when the access check throws', async () => {
    mockHasPermission.mockReturnValue(false);
    mockCanAccess.mockRejectedValue(new Error('storage down'));
    await expect(canPlayExperience('student@example.edu', 'exp_1')).resolves.toBe(false);
  });
});

describe('canRunAdminAgent', () => {
  it('uses the same rule as the analytics API (canManageClasses)', async () => {
    mockCanManage.mockResolvedValue(true);
    await expect(canRunAdminAgent('educator@example.edu', 'exp_1')).resolves.toBe(true);
    expect(mockCanManage).toHaveBeenCalledWith('exp_1', 'educator@example.edu');
  });

  it('denies users who cannot manage classes', async () => {
    mockCanManage.mockResolvedValue(false);
    await expect(canRunAdminAgent('student@example.edu', 'exp_1')).resolves.toBe(false);
  });

  it('denies when there is no signed-in user or the id is malformed', async () => {
    await expect(canRunAdminAgent(undefined, 'exp_1')).resolves.toBe(false);
    await expect(canRunAdminAgent('admin@example.edu', 'a/b')).resolves.toBe(false);
    expect(mockCanManage).not.toHaveBeenCalled();
  });

  it('fails closed when the check throws', async () => {
    mockCanManage.mockRejectedValue(new Error('storage down'));
    await expect(canRunAdminAgent('admin@example.edu', 'exp_1')).resolves.toBe(false);
  });
});

describe('createExperienceAccessChecker', () => {
  it('caches successful checks for a few minutes', async () => {
    let time = 1_000_000;
    const check = jest.fn().mockResolvedValue(true);
    const canUse = createExperienceAccessChecker(() => 'student@example.edu', check, () => time);

    await expect(canUse('exp_1')).resolves.toBe(true);
    await expect(canUse('exp_1')).resolves.toBe(true);
    expect(check).toHaveBeenCalledTimes(1);

    time += 6 * 60 * 1000; // past the cache window
    await expect(canUse('exp_1')).resolves.toBe(true);
    expect(check).toHaveBeenCalledTimes(2);
  });

  it('does not cache denials', async () => {
    const check = jest.fn().mockResolvedValueOnce(false).mockResolvedValueOnce(true);
    const canUse = createExperienceAccessChecker(() => 'student@example.edu', check);

    await expect(canUse('exp_1')).resolves.toBe(false);
    await expect(canUse('exp_1')).resolves.toBe(true);
    expect(check).toHaveBeenCalledTimes(2);
  });

  it('checks each experience separately and passes the current user', async () => {
    const check = jest.fn(async (_email: string | undefined, id: unknown) => id === 'exp_allowed');
    const canUse = createExperienceAccessChecker(() => 'student@example.edu', check);

    await expect(canUse('exp_allowed')).resolves.toBe(true);
    await expect(canUse('exp_other')).resolves.toBe(false);
    expect(check).toHaveBeenCalledWith('student@example.edu', 'exp_other');
  });

  it('rejects malformed ids without calling the check', async () => {
    const check = jest.fn();
    const canUse = createExperienceAccessChecker(() => 'student@example.edu', check);
    await expect(canUse(undefined)).resolves.toBe(false);
    await expect(canUse('../x')).resolves.toBe(false);
    expect(check).not.toHaveBeenCalled();
  });
});
