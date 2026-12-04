import test from 'node:test';
import assert from 'node:assert/strict';
import { StormShaperCore, StormShaperExtension } from './storm_shaper.mjs';

/**
 * Deterministic virtual timer scheduler for testing StormShaperCore without wall-clock sleeps.
 */
class FakeClock {
    constructor() {
        this.now = 0;
        this._nextId = 1;
        /** @type {Map<number, { id: number, runAt: number, fn: () => void }>} */
        this._timers = new Map();
    }

    setTimeout(fn, delayMs) {
        const id = this._nextId++;
        this._timers.set(id, { id, runAt: this.now + Math.max(0, delayMs), fn });
        return id;
    }

    clearTimeout(id) {
        this._timers.delete(id);
    }

    get pendingCount() {
        return this._timers.size;
    }

    async flushMicrotasks(ticks = 8) {
        for (let i = 0; i < ticks; i++) {
            await Promise.resolve();
        }
    }

    /**
     * Advance virtual time by `deltaMs`, firing due timers in chronological order.
     */
    async advance(deltaMs) {
        const target = this.now + deltaMs;
        while (true) {
            let next = null;
            for (const entry of this._timers.values()) {
                if (entry.runAt <= target && (!next || entry.runAt < next.runAt || (entry.runAt === next.runAt && entry.id < next.id))) {
                    next = entry;
                }
            }
            if (!next) break;
            this._timers.delete(next.id);
            this.now = next.runAt;
            next.fn();
            await this.flushMicrotasks();
        }
        this.now = target;
        await this.flushMicrotasks();
    }
}

function makeBulbIds(count) {
    return Array.from({ length: count }, (_, i) => `bulb_${String(i + 1).padStart(2, '0')}`);
}

test('20-bulb burst coalesces into 1 Groupcast (not 20 unicasts) with staggered verification', async () => {
    const clock = new FakeClock();
    const bulbs = makeBulbIds(20);
    /** @type {Map<string, 'ON' | 'OFF'>} */
    const radioState = new Map(bulbs.map((id) => [id, 'ON']));

    const groupcasts = [];
    const unicasts = [];
    const readTimestamps = [];

    const core = new StormShaperCore(
        {
            async sendGroupcast(groupId, targetState) {
                groupcasts.push({ at: clock.now, groupId, targetState });
                for (const id of bulbs) radioState.set(id, targetState);
            },
            async sendUnicast(deviceId, targetState) {
                unicasts.push({ at: clock.now, deviceId, targetState });
                radioState.set(deviceId, targetState);
            },
            async readState(deviceId) {
                readTimestamps.push({ at: clock.now, deviceId });
                return radioState.get(deviceId);
            },
            getGroupMembers: () => bulbs,
        },
        { coalesceWindowMs: 100, verifyDelayMs: 200, staggerMs: 25, maxRetries: 2 },
        clock,
    );

    // Home Assistant fires 20 separate MQTT OFF commands over 20ms.
    for (let i = 0; i < bulbs.length; i++) {
        core.enqueue(bulbs[i], 'OFF', ['living_room']);
        await clock.advance(1);
    }

    // Before coalesce window expires (t=20ms), nothing has been sent yet.
    assert.equal(groupcasts.length, 0);
    assert.equal(unicasts.length, 0);

    // Advance to t=100ms: single Groupcast fires.
    await clock.advance(80);
    assert.equal(groupcasts.length, 1);
    assert.deepEqual(groupcasts[0], { at: 100, groupId: 'living_room', targetState: 'OFF' });
    assert.equal(unicasts.length, 0);

    // Advance through the full staggered verification sweep (200ms + 19*25ms = 675ms).
    await clock.advance(1000);

    assert.equal(unicasts.length, 0, 'healthy bulbs must not trigger any unicasts');
    assert.equal(readTimestamps.length, 20, 'all 20 bulbs should be verified');
    assert.equal(readTimestamps[0].at, 300, 'first read starts at flush + verifyDelayMs (100 + 200)');
    for (let i = 1; i < readTimestamps.length; i++) {
        assert.equal(
            readTimestamps[i].at - readTimestamps[i - 1].at,
            25,
            `verification read #${i} must be staggered by 25ms`,
        );
    }

    for (const id of bulbs) {
        assert.equal(radioState.get(id), 'OFF', `${id} must end OFF`);
    }
    assert.equal(clock.pendingCount, 0, 'no dangling timers after sweep completes');
    assert.equal(core.getStats().groupcastsSent, 1);
    assert.equal(core.getStats().correctiveUnicastsSent, 0);
});

test('1 stubborn bulb dropping Groupcast is detected and healed via corrective unicast (20/20 OFF)', async () => {
    const clock = new FakeClock();
    const bulbs = makeBulbIds(20);
    const stubbornBulb = 'bulb_13';
    /** @type {Map<string, 'ON' | 'OFF'>} */
    const radioState = new Map(bulbs.map((id) => [id, 'ON']));

    const groupcasts = [];
    const unicasts = [];

    const core = new StormShaperCore(
        {
            async sendGroupcast(groupId, targetState) {
                groupcasts.push({ at: clock.now, groupId, targetState });
                for (const id of bulbs) {
                    if (id !== stubbornBulb) {
                        radioState.set(id, targetState);
                    }
                    // stubbornBulb drops the unacknowledged Groupcast and stays ON!
                }
            },
            async sendUnicast(deviceId, targetState) {
                unicasts.push({ at: clock.now, deviceId, targetState });
                radioState.set(deviceId, targetState);
            },
            async readState(deviceId) {
                return radioState.get(deviceId);
            },
            getGroupMembers: () => bulbs,
        },
        { coalesceWindowMs: 100, verifyDelayMs: 200, staggerMs: 25, retryDelayMs: 150, maxRetries: 2 },
        clock,
    );

    for (const id of bulbs) {
        core.enqueue(id, 'OFF', ['living_room']);
    }

    // Flush Groupcast at t=100ms: 19/20 OFF, bulb_13 still ON.
    await clock.advance(100);
    assert.equal(groupcasts.length, 1);
    assert.equal(radioState.get(stubbornBulb), 'ON');

    // Run through verification sweep + follow-up confirmation.
    await clock.advance(1500);

    assert.equal(groupcasts.length, 1);
    assert.equal(unicasts.length, 1, 'only the single stubborn bulb should receive a corrective unicast');
    assert.equal(unicasts[0].deviceId, stubbornBulb);
    assert.equal(unicasts[0].targetState, 'OFF');
    assert.equal(unicasts[0].at, 100 + 200 + 12 * 25, 'corrective unicast fires when bulb_13 slot is verified');

    const offCount = [...radioState.values()].filter((s) => s === 'OFF').length;
    assert.equal(offCount, 20, '20/20 bulbs must be OFF after healing');

    const stats = core.getStats();
    assert.equal(stats.groupcastsSent, 1);
    assert.equal(stats.correctiveUnicastsSent, 1);
    assert.equal(stats.healed, 1);
    assert.equal(stats.exhausted, 0);
    assert.equal(clock.pendingCount, 0);
});

test('corrective unicasts are strictly bounded by maxRetries on unreachable bulb', async () => {
    const clock = new FakeClock();
    const bulbs = ['bulb_01', 'bulb_02'];
    const radioState = new Map([['bulb_01', 'ON'], ['bulb_02', 'ON']]);
    const unicasts = [];

    const core = new StormShaperCore(
        {
            async sendGroupcast(_groupId, targetState) {
                radioState.set('bulb_01', targetState);
                // bulb_02 is dead/unreachable and never changes state.
            },
            async sendUnicast(deviceId, targetState) {
                unicasts.push({ at: clock.now, deviceId, targetState });
            },
            async readState(deviceId) {
                return radioState.get(deviceId);
            },
        },
        { coalesceWindowMs: 100, verifyDelayMs: 200, staggerMs: 25, retryDelayMs: 150, maxRetries: 2 },
        clock,
    );

    core.enqueue('bulb_01', 'OFF', ['office']);
    core.enqueue('bulb_02', 'OFF', ['office']);

    await clock.advance(2000);

    assert.equal(unicasts.length, 2, 'must stop strictly after maxRetries=2');
    assert.equal(core.getStats().correctiveUnicastsSent, 2);
    assert.equal(core.getStats().exhausted, 1);
    assert.equal(clock.pendingCount, 0);
});

test('newer opposite command cancels pending verification and retries (zero rubber-banding)', async () => {
    const clock = new FakeClock();
    const bulbs = makeBulbIds(5);
    const radioState = new Map(bulbs.map((id) => [id, 'ON']));
    const unicasts = [];

    const core = new StormShaperCore(
        {
            async sendGroupcast(_groupId, targetState) {
                for (const id of bulbs) {
                    if (id !== 'bulb_03') radioState.set(id, targetState);
                }
            },
            async sendUnicast(deviceId, targetState) {
                unicasts.push({ at: clock.now, deviceId, targetState });
                radioState.set(deviceId, targetState);
            },
            async readState(deviceId) {
                return radioState.get(deviceId);
            },
        },
        { coalesceWindowMs: 100, verifyDelayMs: 200, staggerMs: 25, retryDelayMs: 150, maxRetries: 2 },
        clock,
    );

    // All 5 bulbs commanded OFF.
    for (const id of bulbs) core.enqueue(id, 'OFF', ['bedroom']);
    await clock.advance(100); // Groupcast OFF fires; verifications scheduled at t=300..400ms.

    // At t=200ms (before bulb_03's verification at t=350ms), user turns bulb_03 ON.
    await clock.advance(100);
    core.enqueue('bulb_03', 'ON', ['bedroom']);

    // Let everything drain completely.
    await clock.advance(1500);

    assert.equal(radioState.get('bulb_03'), 'ON', 'bulb_03 must stay ON and never rubber-band to OFF');
    const bulb3OffUnicasts = unicasts.filter((u) => u.deviceId === 'bulb_03' && u.targetState === 'OFF');
    assert.equal(bulb3OffUnicasts.length, 0, 'stale OFF corrective unicast must never be sent');
    assert.equal(core.getStats().verificationsCancelled >= 1, true);
    assert.equal(core.getStats().superseded >= 1, true);
    assert.equal(clock.pendingCount, 0);
});

test('in-flight readState superseded by slider drag does not rubber-band', async () => {
    const clock = new FakeClock();
    let resolveInFlightRead;
    const unicasts = [];

    const core = new StormShaperCore(
        {
            async sendGroupcast() {},
            async sendUnicast(deviceId, targetState) {
                unicasts.push({ deviceId, targetState });
            },
            readState(deviceId) {
                if (deviceId === 'bulb_02') {
                    return new Promise((resolve) => {
                        resolveInFlightRead = resolve;
                    });
                }
                return Promise.resolve('OFF');
            },
        },
        { coalesceWindowMs: 100, verifyDelayMs: 200, staggerMs: 25, maxRetries: 2 },
        clock,
    );

    core.enqueue('bulb_01', 'OFF', ['hallway']);
    core.enqueue('bulb_02', 'OFF', ['hallway']);

    // Advance to t=325ms so bulb_02's readState is in-flight.
    await clock.advance(325);
    assert.equal(typeof resolveInFlightRead, 'function', 'bulb_02 readState should be in-flight');

    // User drags brightness slider while readState is awaiting radio response.
    core.supersede('bulb_02');

    // Now the stale radio response arrives claiming bulb_02 is ON.
    resolveInFlightRead('ON');
    await clock.advance(1000);

    assert.equal(unicasts.length, 0, 'stale in-flight read must be ignored after supersede');
    assert.equal(clock.pendingCount, 0);
});

test('StormShaperExtension integrates with Z2M eventBus and group.command API', async () => {
    const listeners = [];
    const groupCommands = [];
    const deviceStates = new Map([
        ['desk_1', 1],
        ['desk_2', 1],
        ['desk_3', 1],
    ]);

    const makeDevice = (name, ieeeAddr) => ({
        name,
        ieeeAddr,
        endpoint: () => ({
            async command(_cluster, cmd) {
                deviceStates.set(name, cmd === 'on' ? 1 : 0);
            },
            async read() {
                return { onOff: deviceStates.get(name) };
            },
        }),
    });

    const devices = new Map([
        ['desk_1', makeDevice('desk_1', '0x0001')],
        ['desk_2', makeDevice('desk_2', '0x0002')],
        ['desk_3', makeDevice('desk_3', '0x0003')],
    ]);

    const officeGroup = {
        name: 'office_lights',
        isGroup: () => true,
        zh: {
            members: [
                { deviceIeeeAddress: '0x0001', name: 'desk_1' },
                { deviceIeeeAddress: '0x0002', name: 'desk_2' },
                { deviceIeeeAddress: '0x0003', name: 'desk_3' },
            ],
            async command(cluster, cmd, payload, options) {
                groupCommands.push({ cluster, cmd, payload, options });
                for (const key of deviceStates.keys()) {
                    deviceStates.set(key, cmd === 'on' ? 1 : 0);
                }
            },
        },
    };

    const zigbee = {
        resolveEntity(id) {
            if (id === 'office_lights') return officeGroup;
            if (devices.has(id)) return devices.get(id);
            for (const dev of devices.values()) {
                if (dev.ieeeAddr === id) return dev;
            }
            return null;
        },
        groupsIterator: () => [officeGroup],
    };

    const eventBus = {
        onMQTTMessage(_owner, cb) {
            listeners.push(cb);
        },
        removeListeners() {
            listeners.length = 0;
        },
    };

    const settings = {
        get: () => ({
            mqtt: { base_topic: 'zigbee2mqtt' },
            storm_shaper: { coalesceWindowMs: 20, verifyDelayMs: 30, staggerMs: 5, retryDelayMs: 20 },
        }),
    };

    const ext = new StormShaperExtension(zigbee, null, null, null, eventBus, settings, {
        debug() {},
        info() {},
        warn() {},
        error() {},
    });

    await ext.start();
    assert.equal(listeners.length, 1);

    for (const name of ['desk_1', 'desk_2', 'desk_3']) {
        listeners[0]({ topic: `zigbee2mqtt/${name}/set`, message: '{"state":"OFF"}' });
    }

    await new Promise((r) => setTimeout(r, 120));

    assert.equal(groupCommands.length, 1);
    assert.deepEqual(groupCommands[0], {
        cluster: 'genOnOff',
        cmd: 'off',
        payload: {},
        options: { disableDefaultResponse: true },
    });

    await ext.stop();
    assert.equal(listeners.length, 0);
});

test('stop() mid-flush prevents remaining groupcasts and OFF polarity pass from firing', async () => {
    const clock = new FakeClock();
    const groupcasts = [];
    const unicasts = [];
    let resolveFirstGroupcast;

    const core = new StormShaperCore(
        {
            sendGroupcast(groupId, targetState) {
                groupcasts.push({ groupId, targetState });
                if (groupcasts.length === 1) {
                    return new Promise((resolve) => {
                        resolveFirstGroupcast = resolve;
                    });
                }
                return Promise.resolve();
            },
            async sendUnicast(deviceId, targetState) {
                unicasts.push({ deviceId, targetState });
            },
            async readState() {
                return 'ON';
            },
        },
        { coalesceWindowMs: 100, verifyDelayMs: 200, staggerMs: 25, maxRetries: 2 },
        clock,
    );

    // Two ON groups + one OFF group + one uncovered device in the same coalesce batch.
    core.enqueue('a1', 'ON', ['group_a']);
    core.enqueue('a2', 'ON', ['group_a']);
    core.enqueue('b1', 'ON', ['group_b']);
    core.enqueue('b2', 'ON', ['group_b']);
    core.enqueue('c1', 'OFF', ['group_c']);
    core.enqueue('c2', 'OFF', ['group_c']);
    core.enqueue('solo', 'OFF', ['group_solo']);

    // Flush starts: first groupcast is in-flight.
    await clock.advance(100);
    assert.equal(groupcasts.length, 1);
    assert.equal(typeof resolveFirstGroupcast, 'function');

    // Call stop() while first groupcast is awaiting transport.
    core.stop();
    resolveFirstGroupcast();
    await clock.flushMicrotasks();
    await clock.advance(1000);

    assert.equal(groupcasts.length, 1, 'remaining ON and OFF groupcasts must not fire after stop()');
    assert.equal(unicasts.length, 0, 'uncovered unicasts must not fire after stop()');
    assert.equal(clock.pendingCount, 0, 'no verification timers should be scheduled after stop()');
});

test('superseding members mid-flush prevents stale subsequent groupcasts and OFF polarity pass', async () => {
    const clock = new FakeClock();
    const groupcasts = [];
    const unicasts = [];
    let resolveFirstGroupcast;

    const core = new StormShaperCore(
        {
            sendGroupcast(groupId, targetState) {
                groupcasts.push({ groupId, targetState });
                if (groupcasts.length === 1) {
                    return new Promise((resolve) => {
                        resolveFirstGroupcast = resolve;
                    });
                }
                return Promise.resolve();
            },
            async sendUnicast(deviceId, targetState) {
                unicasts.push({ deviceId, targetState });
            },
            async readState() {
                return 'ON';
            },
        },
        { coalesceWindowMs: 100, verifyDelayMs: 200, staggerMs: 25, maxRetries: 2 },
        clock,
    );

    // group_a (ON) will dispatch first (alphabetical tiebreak), then group_b (ON), then group_c (OFF).
    core.enqueue('a1', 'ON', ['group_a']);
    core.enqueue('a2', 'ON', ['group_a']);
    core.enqueue('b1', 'ON', ['group_b']);
    core.enqueue('b2', 'ON', ['group_b']);
    core.enqueue('c1', 'OFF', ['group_c']);
    core.enqueue('c2', 'OFF', ['group_c']);

    await clock.advance(100);
    assert.equal(groupcasts.length, 1);
    assert.deepEqual(groupcasts[0], { groupId: 'group_a', targetState: 'ON' });

    // While group_a is in-flight, supersede b1 (partial group_b) and both c1 & c2 (all of group_c).
    core.supersede('b1');
    core.supersede('c1');
    core.supersede('c2');

    resolveFirstGroupcast();
    await clock.flushMicrotasks();

    assert.equal(groupcasts.length, 1, 'group_b and group_c must not fire groupcasts after members were superseded');
    assert.deepEqual(
        unicasts,
        [{ deviceId: 'b2', targetState: 'ON' }],
        'only the non-superseded sibling b2 should receive a direct unicast fallback',
    );
});

test('requireFullGroupMatch fails closed to unicasts when getGroupMembers is missing, non-array, or empty', async () => {
    const cases = [
        { name: 'missing getGroupMembers', getGroupMembers: undefined },
        { name: 'getGroupMembers returns undefined', getGroupMembers: () => undefined },
        { name: 'getGroupMembers returns null', getGroupMembers: () => null },
        { name: 'getGroupMembers returns empty array', getGroupMembers: () => [] },
    ];

    for (const tc of cases) {
        const clock = new FakeClock();
        const groupcasts = [];
        const unicasts = [];

        const transport = {
            async sendGroupcast(groupId, targetState) {
                groupcasts.push({ groupId, targetState });
            },
            async sendUnicast(deviceId, targetState) {
                unicasts.push({ deviceId, targetState });
            },
            async readState() {
                return 'OFF';
            },
        };
        if (tc.getGroupMembers !== undefined) {
            transport.getGroupMembers = tc.getGroupMembers;
        }

        const core = new StormShaperCore(
            transport,
            { coalesceWindowMs: 100, requireFullGroupMatch: true },
            clock,
        );

        core.enqueue('bulb_01', 'OFF', ['kitchen']);
        core.enqueue('bulb_02', 'OFF', ['kitchen']);

        await clock.advance(100);

        assert.equal(groupcasts.length, 0, `${tc.name}: must fail closed and not emit a groupcast`);
        assert.deepEqual(
            unicasts,
            [
                { deviceId: 'bulb_01', targetState: 'OFF' },
                { deviceId: 'bulb_02', targetState: 'OFF' },
            ],
            `${tc.name}: must fall back safely to direct unicasts`,
        );
    }

    // Positive control: when getGroupMembers returns the exact full member list, groupcast is allowed.
    const clock = new FakeClock();
    const groupcasts = [];
    const unicasts = [];
    const core = new StormShaperCore(
        {
            async sendGroupcast(groupId, targetState) {
                groupcasts.push({ groupId, targetState });
            },
            async sendUnicast(deviceId, targetState) {
                unicasts.push({ deviceId, targetState });
            },
            async readState() {
                return 'OFF';
            },
            getGroupMembers: () => ['bulb_01', 'bulb_02'],
        },
        { coalesceWindowMs: 100, requireFullGroupMatch: true },
        clock,
    );

    core.enqueue('bulb_01', 'OFF', ['kitchen']);
    core.enqueue('bulb_02', 'OFF', ['kitchen']);
    await clock.advance(100);

    assert.equal(groupcasts.length, 1, 'full match with valid getGroupMembers should emit groupcast');
    assert.equal(unicasts.length, 0);
});

test('StormShaperExtension intercepts emitMQTTMessage before Z2M Publish and passes through non-coalesced messages', async () => {
    const publishCalls = [];
    const groupCommands = [];
    const deviceStates = new Map([
        ['desk_1', 1],
        ['desk_2', 1],
        ['desk_3', 1],
        ['solo_lamp', 1],
    ]);

    const makeDevice = (name, ieeeAddr) => ({
        name,
        ieeeAddr,
        endpoint: () => ({
            async command(_cluster, cmd) {
                deviceStates.set(name, cmd === 'on' ? 1 : 0);
            },
            async read() {
                return { onOff: deviceStates.get(name) };
            },
        }),
    });

    const devices = new Map([
        ['desk_1', makeDevice('desk_1', '0x0001')],
        ['desk_2', makeDevice('desk_2', '0x0002')],
        ['desk_3', makeDevice('desk_3', '0x0003')],
        ['solo_lamp', makeDevice('solo_lamp', '0x0004')],
    ]);

    const officeGroup = {
        name: 'office_lights',
        isGroup: () => true,
        zh: {
            members: [
                { deviceIeeeAddress: '0x0001', name: 'desk_1' },
                { deviceIeeeAddress: '0x0002', name: 'desk_2' },
                { deviceIeeeAddress: '0x0003', name: 'desk_3' },
            ],
            async command(cluster, cmd, payload, options) {
                groupCommands.push({ cluster, cmd, payload, options });
                for (const key of ['desk_1', 'desk_2', 'desk_3']) {
                    deviceStates.set(key, cmd === 'on' ? 1 : 0);
                }
            },
        },
    };

    const zigbee = {
        resolveEntity(id) {
            if (id === 'office_lights') return officeGroup;
            if (devices.has(id)) return devices.get(id);
            for (const dev of devices.values()) {
                if (dev.ieeeAddr === id) return dev;
            }
            return null;
        },
        groupsIterator: () => [officeGroup],
    };

    const eventBus = {
        emitMQTTMessage(data) {
            publishCalls.push(data);
        },
    };
    const originalEmit = eventBus.emitMQTTMessage;

    const settings = {
        get: () => ({
            mqtt: { base_topic: 'zigbee2mqtt' },
            storm_shaper: { coalesceWindowMs: 20, verifyDelayMs: 30, staggerMs: 5, retryDelayMs: 20 },
        }),
    };

    const ext = new StormShaperExtension(zigbee, null, null, null, eventBus, settings, {
        debug() {},
        info() {},
        warn() {},
        error() {},
    });

    await ext.start();
    assert.notEqual(eventBus.emitMQTTMessage, originalEmit, 'start() should wrap eventBus.emitMQTTMessage');

    // 1. Grouped pure ON/OFF commands (both /set and /set/state) are intercepted before Publish.
    eventBus.emitMQTTMessage({ topic: 'zigbee2mqtt/desk_1/set', message: '{"state":"OFF"}' });
    eventBus.emitMQTTMessage({ topic: 'zigbee2mqtt/desk_2/set/state', message: 'OFF' });
    eventBus.emitMQTTMessage({ topic: 'zigbee2mqtt/desk_3/set', message: '{"state":"OFF"}' });
    assert.equal(publishCalls.length, 0, 'Z2M Publish listener must NOT be invoked for coalesced grouped ON/OFF');

    // 2. Non-grouped device ON/OFF passes through to Publish.
    const soloMsg = { topic: 'zigbee2mqtt/solo_lamp/set', message: '{"state":"OFF"}' };
    eventBus.emitMQTTMessage(soloMsg);
    assert.equal(publishCalls.length, 1);
    assert.deepEqual(publishCalls[0], soloMsg);

    // 3. Non-pure-ON/OFF command passes through to Publish.
    const dimMsg = { topic: 'zigbee2mqtt/desk_1/set', message: '{"state":"ON","brightness":128}' };
    eventBus.emitMQTTMessage(dimMsg);
    assert.equal(publishCalls.length, 2);
    assert.deepEqual(publishCalls[1], dimMsg);

    await new Promise((r) => setTimeout(r, 120));
    assert.equal(groupCommands.length, 1, 'remaining grouped devices should still fire 1 Groupcast');
    assert.equal(groupCommands[0].cmd, 'off');

    // 4. stop() restores original emitMQTTMessage cleanly.
    await ext.stop();
    assert.equal(eventBus.emitMQTTMessage, originalEmit, 'stop() must restore original emitMQTTMessage');

    const postStopMsg = { topic: 'zigbee2mqtt/desk_2/set', message: '{"state":"ON"}' };
    eventBus.emitMQTTMessage(postStopMsg);
    assert.equal(publishCalls.length, 3, 'messages after stop() must pass through to original emitMQTTMessage');
});

test('StormShaperExtension /set/<attribute> subtopics (e.g. /set/brightness) supersede pending verifications', async () => {
    const publishCalls = [];
    const unicasts = [];
    const deviceStates = new Map([
        ['desk_1', 1],
        ['desk_2', 1],
    ]);

    const makeDevice = (name, ieeeAddr) => ({
        name,
        ieeeAddr,
        endpoint: () => ({
            async command(_cluster, cmd) {
                unicasts.push({ name, cmd });
                deviceStates.set(name, cmd === 'on' ? 1 : 0);
            },
            async read() {
                return { onOff: deviceStates.get(name) };
            },
        }),
    });

    const devices = new Map([
        ['desk_1', makeDevice('desk_1', '0x0001')],
        ['desk_2', makeDevice('desk_2', '0x0002')],
    ]);

    const officeGroup = {
        name: 'office_lights',
        isGroup: () => true,
        zh: {
            members: [
                { deviceIeeeAddress: '0x0001', name: 'desk_1' },
                { deviceIeeeAddress: '0x0002', name: 'desk_2' },
            ],
            async command() {
                // Simulate desk_1 dropping the groupcast (stays ON) while desk_2 turns OFF.
                deviceStates.set('desk_2', 0);
            },
        },
    };

    const zigbee = {
        resolveEntity(id) {
            if (id === 'office_lights') return officeGroup;
            if (devices.has(id)) return devices.get(id);
            for (const dev of devices.values()) {
                if (dev.ieeeAddr === id) return dev;
            }
            return null;
        },
        groupsIterator: () => [officeGroup],
    };

    const eventBus = {
        emitMQTTMessage(data) {
            publishCalls.push(data);
        },
    };

    const settings = {
        get: () => ({
            mqtt: { base_topic: 'zigbee2mqtt' },
            storm_shaper: { coalesceWindowMs: 20, verifyDelayMs: 60, staggerMs: 10, retryDelayMs: 20 },
        }),
    };

    const ext = new StormShaperExtension(zigbee, null, null, null, eventBus, settings, {
        debug() {},
        info() {},
        warn() {},
        error() {},
    });

    await ext.start();

    // Coalesce OFF for desk_1 + desk_2; after 20ms groupcast fires and verification is pending for 60ms.
    eventBus.emitMQTTMessage({ topic: 'zigbee2mqtt/desk_1/set', message: '{"state":"OFF"}' });
    eventBus.emitMQTTMessage({ topic: 'zigbee2mqtt/desk_2/set', message: '{"state":"OFF"}' });
    assert.equal(publishCalls.length, 0);

    // Wait for groupcast to flush and verification timers to be scheduled.
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(ext.core.getPendingVerificationCount(), 2);

    // User drags brightness slider via /set/brightness on desk_1 before verification runs.
    const brightnessMsg = { topic: 'zigbee2mqtt/desk_1/set/brightness', message: '180' };
    eventBus.emitMQTTMessage(brightnessMsg);

    assert.equal(publishCalls.length, 1, '/set/brightness must pass through to Z2M Publish');
    assert.deepEqual(publishCalls[0], brightnessMsg);
    assert.equal(ext.core.getStats().superseded, 1, '/set/brightness must call supersede on desk_1');
    assert.equal(ext.core.getPendingVerificationCount(), 1, 'desk_1 pending verification must be cancelled');

    // Wait for desk_2 verification to finish and ensure desk_1 never gets rubber-banded to OFF.
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(unicasts.length, 0, 'desk_1 must not receive stale corrective OFF unicast after /set/brightness');

    // Also verify group-level /set/<attribute> supersedes all group members and passes through.
    eventBus.emitMQTTMessage({ topic: 'zigbee2mqtt/desk_1/set', message: '{"state":"OFF"}' });
    eventBus.emitMQTTMessage({ topic: 'zigbee2mqtt/desk_2/set', message: '{"state":"OFF"}' });
    const groupColorMsg = { topic: 'zigbee2mqtt/office_lights/set/color_temp', message: '350' };
    eventBus.emitMQTTMessage(groupColorMsg);
    assert.equal(publishCalls.length, 2);
    assert.deepEqual(publishCalls[1], groupColorMsg);
    assert.equal(ext.core.getStats().superseded, 3, 'group /set/color_temp must supersede both members');

    await ext.stop();
});
