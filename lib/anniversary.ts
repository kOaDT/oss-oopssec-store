const LAUNCH_YEAR = 2025;
const DECEMBER = 11;
const FIRST_DAY = 17;
const LAST_DAY = 23;

// Reads the local calendar date, so the window follows the player's own timezone.
export function getAnniversaryAge(date: Date): number | null {
  const day = date.getDate();
  if (date.getMonth() !== DECEMBER || day < FIRST_DAY || day > LAST_DAY) {
    return null;
  }

  const age = date.getFullYear() - LAUNCH_YEAR;
  return age >= 1 ? age : null;
}
