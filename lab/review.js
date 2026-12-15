/* Local comparison snapshots hold the exact assumptions, observations and
 * selections used at capture. A saved snapshot is self-reported, not signed. */
;(function (root) {
  'use strict';
  const Pilot = root.Pilot;
  const own = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);

  function day(value) {
    const date = typeof value === 'string' ? value.trim() : '';
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || date.startsWith('0000-') ||
        !Number.isFinite(Date.parse(date)) || new Date(date).toISOString().slice(0, 10) !== date) {
      throw new Error('Use a valid calendar date in YYYY-MM-DD format.');
    }
    return date;
  }

  // The document order is authoritative, regardless of checkbox click order.
  function selection(doc, ids) {
    if (!Array.isArray(ids) || ids.length > 14 || Reflect.ownKeys(ids).length !== ids.length + 1) {
      throw new Error('Supply a list of selected task IDs.');
    }
    const selected = new Set();
    for (let i = 0; i < ids.length; i++) {
      const field = Object.getOwnPropertyDescriptor(ids, i);
      if (!field || !own(field, 'value') || typeof field.value !== 'string' ||
          !doc.items.some(t => t.id === field.value)) {
        throw new Error('The plan includes an unknown task.');
      }
      if (selected.has(field.value)) throw new Error('The plan includes a duplicate task.');
      selected.add(field.value);
    }
    const funded = doc.items.filter(t => selected.has(t.id));
    return {
      ids: funded.map(t => t.id),
      hours: funded.reduce((h, t) => h + t.hours, 0)
    };
  }

  function capture(doc, ids, today) {
    const date = day(today);
    const initial = Pilot.validate(doc, date);
    const chosen = selection(initial, ids);
    if (chosen.hours > initial.budget) throw new Error('The worklist exceeds the preparation budget.');
    return {initial, ids: chosen.ids, date};
  }

  function restore(raw, today) {
    const keys = ['initial', 'ids', 'date'];
    if (!raw || typeof raw !== 'object' || Array.isArray(raw) ||
        ![null, Object.prototype].includes(Object.getPrototypeOf(raw)) ||
        Reflect.ownKeys(raw).length !== keys.length ||
        keys.some(k => !own(raw, k) || !own(Object.getOwnPropertyDescriptor(raw, k), 'value'))) {
      throw new Error('The saved comparison has invalid fields.');
    }
    const date = day(raw.date);
    if (date > day(today)) throw new Error('The saved comparison cannot be in the future.');
    // Check original evidence against the saved date, not just the import date.
    return capture(raw.initial, raw.ids, date);
  }

  function score(doc, ids, today) {
    const clean = Pilot.validate(doc, today);
    const chosen = selection(clean, ids);
    let passes = 0, criticalPasses = 0;
    const rows = clean.items.map(item => {
      const route = chosen.ids.includes(item.id) ? 'ready' : 'base';
      const result = Pilot.evaluate(item, route, today);
      if (result.pass) {
        passes++;
        if (item.critical) criticalPasses++;
      }
      return {id: item.id, route, result};
    });
    return {...chosen, criticalPasses, passes, rows};
  }

  function changes(snapshot, doc, today) {
    const {initial, date} = restore(snapshot, today);
    const current = Pilot.validate(doc, today);
    const mismatch = reason => ({compatible: false, reason, extraDrills: 0});
    if (initial.scenario !== current.scenario) return mismatch('The outage scenario changed.');
    if (initial.budget !== current.budget) return mismatch('The preparation budget changed.');
    if (initial.items.length !== current.items.length) return mismatch('Tasks were added or removed.');
    let extraDrills = 0;
    for (let i = 0; i < initial.items.length; i++) {
      const {drills: previous, ...before} = initial.items[i];
      const {drills, ...after} = current.items[i];
      // Pilot.validate rebuilds records in a fixed key order. Preserve item
      // order too, as the planner uses that order to break exact ties.
      if (before.id !== after.id) return mismatch('Tasks or their order changed.');
      if (JSON.stringify(before) !== JSON.stringify(after)) {
        return mismatch('A task, target, route or preparation estimate changed.');
      }
      if (JSON.stringify(previous) !== JSON.stringify(drills.slice(0, previous.length))) {
        return mismatch('An original drill was changed or removed.');
      }
      const appended = drills.slice(previous.length);
      if (appended.some(d => d.date < date)) {
        return mismatch('A newly entered drill predates the saved plan.');
      }
      extraDrills += appended.length;
    }
    return {compatible: true, reason: '', extraDrills};
  }

  const api = {capture, restore, score, changes};
  root.CompareLab = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(globalThis);
