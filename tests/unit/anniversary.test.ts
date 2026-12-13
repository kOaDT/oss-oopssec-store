import { getAnniversaryAge } from "../../lib/anniversary";

describe("getAnniversaryAge", () => {
  it("returns the lab's age from December 17 through December 23", () => {
    expect(getAnniversaryAge(new Date(2026, 11, 17, 0, 0))).toBe(1);
    expect(getAnniversaryAge(new Date(2026, 11, 20, 12, 0))).toBe(1);
    expect(getAnniversaryAge(new Date(2026, 11, 23, 23, 59))).toBe(1);
  });

  it("returns null the day before and the day after the window", () => {
    expect(getAnniversaryAge(new Date(2026, 11, 16, 23, 59))).toBeNull();
    expect(getAnniversaryAge(new Date(2026, 11, 24, 0, 0))).toBeNull();
  });

  it("returns null on the same days of another month", () => {
    expect(getAnniversaryAge(new Date(2026, 10, 17))).toBeNull();
    expect(getAnniversaryAge(new Date(2027, 0, 17))).toBeNull();
  });

  it("returns null during the launch week itself, when the lab is not a year old", () => {
    expect(getAnniversaryAge(new Date(2025, 11, 17))).toBeNull();
  });

  it("counts one more year at each later anniversary", () => {
    expect(getAnniversaryAge(new Date(2027, 11, 17))).toBe(2);
    expect(getAnniversaryAge(new Date(2030, 11, 23))).toBe(5);
  });
});
