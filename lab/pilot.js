/* One outage per portfolio. All durations are minutes except preparation effort,
 * which is measured in hours. Pass an ISO calendar date as "today" to make a
 * saved exercise replayable without relying on the clock or local time zone.
 */
(function (root) {
  'use strict';
  const DAY = 86400000;
  const own = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);

  // The interchange format is plain JSON. Rebuild records field by field so
  // imported data cannot add properties to the model or supply executable code.
  function fields(obj, keys, label) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj) ||
        ![null, Object.prototype].includes(Object.getPrototypeOf(obj))) {
      throw new Error(label + ' must be a plain record.');
    }
    for (const key of Reflect.ownKeys(obj)) {
      if (!keys.includes(key) || !own(Object.getOwnPropertyDescriptor(obj, key), 'value')) {
        throw new Error(label + ' contains an unexpected field.');
      }
    }
    for (const key of keys) {
      if (!own(obj, key) && key !== 'ref') throw new Error(label + ' is missing ' + key + '.');
    }
  }

  function list(value, limit, label, clean) {
    if (!Array.isArray(value) || value.length > limit ||
        Reflect.ownKeys(value).length !== value.length + 1) {
      throw new Error(label + ' must be a list with up to ' + limit + ' entries.');
    }
    const result = [];
    for (let i = 0; i < value.length; i++) {
      const field = Object.getOwnPropertyDescriptor(value, i);
      if (!field || !own(field, 'value')) throw new Error(label + ' must contain complete entries.');
      result.push(clean(field.value, i));
    }
    return result;
  }

  function text(value, label, optional = false) {
    if (typeof value !== 'string') throw new Error(label + ' must be plain text.');
    const clean = value.trim();
    if (!optional && !clean) throw new Error(label + ' is required.');
    if ([...clean].length > 80) throw new Error(label + ' must have at most 80 characters.');
    if (/[<>\u0000-\u001f\u007f-\u009f\u2028-\u202e\u2066-\u2069]/u.test(clean)) {
      throw new Error(label + ' contains unsupported characters.');
    }
    return clean;
  }

  function flag(value, label) {
    if (typeof value !== 'boolean') throw new Error(label + ' must be true or false.');
    return value;
  }

  function integer(value, low, high, label) {
    if (!Number.isInteger(value) || value < low || value > high) {
      throw new Error(label + ' must be a whole number from ' + low + ' to ' + high + '.');
    }
    return value;
  }

  function date(value, label) {
    const clean = text(value, label);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(clean) || clean.startsWith('0000-') ||
        !Number.isFinite(Date.parse(clean)) || new Date(clean).toISOString().slice(0, 10) !== clean) {
      throw new Error(label + ' must be a real date in YYYY-MM-DD format.');
    }
    return clean;
  }

  function route(value, label) {
    const name = text(value, label);
    if (name !== 'base' && name !== 'ready') throw new Error(label + ' must be base or ready.');
    return name;
  }

  function times(row, label) {
    return {
      time: row.time === null ? null : integer(row.time, 0, 10080, label + ' recovery time'),
      age: row.age === null ? null : integer(row.age, 0, 10080, label + ' data age')
    };
  }

  function cleanItem(row, today, label) {
    fields(row, ['id', 'client', 'task', 'owner', 'critical', 'rto', 'rpo', 'work', 'hours',
      'base', 'ready', 'drills'], label);
    const id = text(row.id, label + ' ID');
    if (!/^[a-zA-Z0-9_-]{1,40}$/.test(id) || id === 'prototype' || own(Object.prototype, id)) {
      throw new Error(label + ' needs a safe ID of 1–40 letters, numbers, underscores or hyphens.');
    }
    fields(row.base, ['time', 'age'], label + ' current route');
    fields(row.ready, ['time', 'age'], label + ' prepared route');
    return {
      id,
      client: text(row.client, label + ' client'),
      task: text(row.task, label + ' task'),
      owner: text(row.owner, label + ' owner'),
      critical: flag(row.critical, label + ' critical status'),
      rto: integer(row.rto, 1, 10080, label + ' recovery deadline'),
      rpo: integer(row.rpo, 0, 10080, label + ' data age target'),
      work: text(row.work, label + ' work'),
      hours: integer(row.hours, 1, 160, label + ' preparation hours'),
      base: times(row.base, label + ' current route'),
      ready: times(row.ready, label + ' prepared route'),
      drills: list(row.drills, 40, label + ' drills', (entry, n) => {
        const name = label + ' drill ' + (n + 1);
        fields(entry, ['route', 'date', 'time', 'age', 'completed', 'ref'], name);
        const when = date(entry.date, name + ' date');
        if (when > today) throw new Error(name + ' cannot be in the future.');
        return {
          route: route(entry.route, name + ' route'),
          date: when,
          ...times(entry, name),
          completed: flag(entry.completed, name + ' completion'),
          ref: own(entry, 'ref') ? text(entry.ref, name + ' reference', true) : ''
        };
      })
    };
  }

  function validate(doc, today) {
    const asOf = date(today, 'Review date');
    fields(doc, ['version', 'scenario', 'budget', 'items'], 'Portfolio');
    if (doc.version !== 2) throw new Error('Use a version 2 portfolio.');
    const ids = new Set(), pairs = new Set();
    return {
      version: 2,
      scenario: text(doc.scenario, 'Outage scenario'),
      budget: integer(doc.budget, 0, 160, 'Preparation budget'),
      items: list(doc.items, 14, 'Workflows', (entry, i) => {
        const row = cleanItem(entry, asOf, 'Workflow ' + (i + 1));
        const key = [row.client, row.task].map(s => s.normalize('NFC').toLowerCase()).join('\0');
        if (ids.has(row.id)) throw new Error('Each workflow ID must be unique.');
        if (pairs.has(key)) throw new Error('That client already has a workflow with this name.');
        ids.add(row.id);
        pairs.add(key);
        return row;
      })
    };
  }

  function result(item, path, today) {
    let drill = null;
    for (const entry of item.drills) {
      if (entry.route === path && (!drill || entry.date >= drill.date)) drill = entry;
    }
    // Never blend a partial drill with a more optimistic estimate.
    const {time, age} = drill || item[path];
    const reasons = [];
    if (time === null) reasons.push('Blocked');
    else if (time > item.rto) reasons.push('Recovery late');
    if (age === null) reasons.push('Data age unknown');
    else if (age > item.rpo) reasons.push('Data too old');
    if (drill && !drill.completed) reasons.push('Task incomplete');
    const due = drill ? new Date(Date.parse(drill.date) + 90 * DAY).toISOString().split('T')[0] : null;
    return {
      time, age, pass: !reasons.length, reason: reasons.join(' · ') || 'Meets both targets',
      drill, stale: !!drill && Date.parse(today) > Date.parse(due), due
    };
  }

  function evaluate(item, path, today) {
    const asOf = date(today, 'Review date');
    return result(cleanItem(item, asOf, 'Workflow'), route(path, 'Route'), asOf);
  }

  function plan(doc, today) {
    const asOf = date(today, 'Review date');
    const {items, budget} = validate(doc, asOf);
    let baseline = 0, criticalBaseline = 0, criticalTotal = 0;
    const deltas = items.map(item => {
      const current = Number(result(item, 'base', asOf).pass);
      const ready = Number(result(item, 'ready', asOf).pass);
      baseline += current;
      if (item.critical) {
        criticalBaseline += current;
        criticalTotal++;
      }
      return ready - current;
    });
    let best = null, considered = 0, minimum = null;
    // At most 16,384 subsets. Include unaffordable sets in the calculation
    // of the minimum hours for critical coverage, never in the chosen plan.
    for (let mask = 0; mask < 2 ** items.length; mask++) {
      let hours = 0, passes = baseline, criticalPasses = criticalBaseline;
      for (let i = 0; i < items.length; i++) {
        if (!(mask & (1 << i))) continue;
        hours += items[i].hours;
        passes += deltas[i];
        if (items[i].critical) criticalPasses += deltas[i];
      }
      if (criticalPasses === criticalTotal && (minimum === null || hours < minimum)) minimum = hours;
      if (hours > budget) continue;
      considered++;
      if (!best || criticalPasses > best.criticalPasses ||
          (criticalPasses === best.criticalPasses && (passes > best.passes ||
            (passes === best.passes && hours < best.hours)))) {
        best = {mask, hours, passes, criticalPasses};
      }
    }
    // Equal outcomes and equal cost keep the first mask in input order.
    const {mask, hours, passes, criticalPasses} = best;
    const ids = items.filter((_, i) => mask & (1 << i)).map(item => item.id);
    return {ids, hours, passes, criticalPasses, baseline, criticalBaseline, considered, minimum};
  }

  const api = {validate, evaluate, plan};
  root.Pilot = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(globalThis);
