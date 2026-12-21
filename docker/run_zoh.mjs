// SPDX-License-Identifier: MIT OR Apache-2.0
import { Controller } from 'zigbee-herdsman';

const channel = Number(process.env.ZOH_CHANNEL || '15');

const controller = new Controller({
    network: {
        panID: 0x1a62,
        extendedPanID: [0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd],
        channelList: [channel],
        networkKey: [1, 3, 5, 7, 9, 11, 13, 15, 0, 2, 4, 6, 8, 10, 12, 13],
    },
    transport: {
        path: process.env.ZOH_SERIAL_PATH || 'tcp://127.0.0.1:19999',
        adapter: 'zoh',
        baudRate: 460800,
        rtscts: false,
    },
    databasePath: '/tmp/zoh.db',
    databaseBackupPath: '/tmp/zoh.db.backup',
    backupPath: '/tmp/zoh_backup.json',
    adapter: {
        disableLED: false,
    },
    acceptJoiningDeviceHandler: () => true,
});

const keepAlive = setInterval(() => {}, 60_000);
let stopping = false;

async function shutdown(signal) {
    if (stopping) {
        return;
    }
    stopping = true;
    clearInterval(keepAlive);
    console.log(`[zoh] received ${signal}, stopping controller...`);
    try {
        await controller.stop();
    } catch (err) {
        console.error('[zoh] error during controller.stop():', err);
    }
    process.exit(0);
}

process.on('SIGTERM', () => {
    void shutdown('SIGTERM');
});
process.on('SIGINT', () => {
    void shutdown('SIGINT');
});

try {
    await controller.start();
    await controller.permitJoin(10);
    const version = await controller.getCoordinatorVersion();
    const coordinator = controller.getDevicesByType('Coordinator')[0];
    const ieee = coordinator?.ieeeAddr ?? 'unknown';
    console.log(`ZOH_READY ieee=${ieee} version=${JSON.stringify(version)}`);
} catch (err) {
    clearInterval(keepAlive);
    console.error('ZOH_ERROR', err);
    process.exit(1);
}
