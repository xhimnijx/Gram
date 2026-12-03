/*
 * E-8: the one amount formatter the browser pages load.
 *
 * Amounts on the wire, in the API, in the wallet and in the chain are INTEGER ATOMS. The display
 * unit is the unit, and 100 atoms = 1 unit (two decimals). This file is the browser twin of
 * `radix_testnet/units.py`; it must stay behaviourally identical to `format_atoms` and
 * `parse_units` there, and `tests/test_units_standard.py` runs both over the same table so a
 * change to one surface cannot silently split the two.
 *
 * Deliberately not used: toFixed (rounds), Number().toLocaleString (locale-dependent grouping),
 * parseFloat (accepts "1.005" and "1e3" and loses precision). Money is parsed from text and
 * formatted from an integer, exactly like the Python side.
 *
 * The rules are stated in docs/UNITS.md:
 *   - render: optional "-", whole part, ".", exactly two fraction digits, no grouping;
 *   - parse: optional "-", no leading zeros, at most two fraction digits, nothing else;
 *   - no rounding anywhere. A value with a third decimal is refused, never rounded.
 */
(function (root) {
  "use strict";

  var ATOMS_PER_UNIT = 100;
  var DECIMALS = 2;

  /** Integer atoms -> the canonical display string. Throws on a non-integer (a float lost an atom). */
  function formatAtoms(atoms) {
    if (typeof atoms !== "number" || !Number.isInteger(atoms)) {
      throw new TypeError("an amount is integer atoms, not " + typeof atoms);
    }
    var sign = atoms < 0 ? "-" : "";
    var magnitude = Math.abs(atoms);
    var whole = Math.floor(magnitude / ATOMS_PER_UNIT);
    var fraction = magnitude % ATOMS_PER_UNIT;
    return sign + String(whole) + "." + String(fraction).padStart(DECIMALS, "0");
  }

  /**
   * Canonical amount text -> integer atoms, or null when the text is not canonical.
   *
   * Accepts "0", "1", "1.2", "1.23", "-0.01". Refuses (returns null) more than two decimals,
   * leading zeros, grouping, whitespace, exponents, "+" and non-strings. Never rounds.
   */
  function parseAtoms(text) {
    if (typeof text !== "string") return null;
    var match = /^(-?)(0|[1-9][0-9]*)(?:\.([0-9]{1,2}))?$/.exec(text);
    if (match === null) return null;
    var whole = Number(match[2]);
    var fraction = (match[3] || "").padEnd(DECIMALS, "0");
    var atoms = whole * ATOMS_PER_UNIT + Number(fraction || "0");
    return match[1] === "-" ? -atoms : atoms;
  }

  root.GramUnits = {
    ATOMS_PER_UNIT: ATOMS_PER_UNIT,
    DECIMALS: DECIMALS,
    formatAtoms: formatAtoms,
    parseAtoms: parseAtoms,
  };
})(typeof globalThis !== "undefined" ? globalThis : this);
