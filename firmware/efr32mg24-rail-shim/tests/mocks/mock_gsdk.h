/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#ifndef OPEN_MULTIPAN_MOCK_GSDK_H
#define OPEN_MULTIPAN_MOCK_GSDK_H

#define RAIL_HAL_HOST_TEST 1

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ---- em_core.h ---- */
#define CORE_DECLARE_IRQ_STATE uint32_t _mock_irq_state = 0u
#define CORE_ENTER_ATOMIC() do { _mock_irq_state = 1u; mock_atomic_depth++; } while (0)
#define CORE_EXIT_ATOMIC()  do { (void)_mock_irq_state; mock_atomic_depth--; } while (0)

extern int mock_atomic_depth;

/* ---- em_device.h (DEVINFO) ---- */
typedef struct {
    uint32_t EUI64L;
    uint32_t EUI64H;
} DEVINFO_TypeDef;

extern DEVINFO_TypeDef g_mock_devinfo;
#define DEVINFO (&g_mock_devinfo)

/* ---- sl_interrupt_manager.h (NVIC IRQ numbers & priority config) ---- */
typedef enum {
    FRC_PRI_IRQn = 0,
    FRC_IRQn = 1,
    MODEM_IRQn = 2,
    RAC_SEQ_IRQn = 3,
    RAC_RSM_IRQn = 4,
    BUFC_IRQn = 5,
    PROTIMER_IRQn = 6,
    SYNTH_IRQn = 7,
    AGC_IRQn = 8,
    LDMA_IRQn = 9,
    EUSART0_RX_IRQn = 10,
    EUSART0_TX_IRQn = 11,
    MOCK_IRQ_COUNT = 12,
} IRQn_Type;

void sl_interrupt_manager_set_irq_priority(IRQn_Type irqn, uint32_t priority);

/* ---- rail.h / rail_types.h ---- */
typedef void *RAIL_Handle_t;
typedef uint32_t RAIL_Time_t;
typedef uint64_t RAIL_Events_t;
typedef int16_t RAIL_TxPower_t;
typedef uint32_t RAIL_TxOptions_t;
typedef uint32_t RAIL_RxOptions_t;
typedef uint32_t RAIL_RadioState_t;
typedef uintptr_t RAIL_RxPacketHandle_t;
typedef uint32_t RAIL_CalMask_t;

typedef struct {
    uint32_t dummy;
} RAIL_CalValues_t;

typedef enum {
    RAIL_STATUS_NO_ERROR = 0,
    RAIL_STATUS_INVALID_PARAMETER = 1,
    RAIL_STATUS_INVALID_STATE = 2,
    RAIL_STATUS_INVALID_CALL = 3,
    RAIL_STATUS_SUSPENDED = 4,
    RAIL_STATUS_SCHED_ERROR = 5,
} RAIL_Status_t;

typedef enum {
    RAIL_RF_STATE_INACTIVE = 0x00u,
    RAIL_RF_STATE_ACTIVE = 0x01u,
    RAIL_RF_STATE_RX = 0x02u,
    RAIL_RF_STATE_TX = 0x04u,
    RAIL_RF_STATE_IDLE = 0x01u,
    RAIL_RF_STATE_RX_ACTIVE = 0x03u,
    RAIL_RF_STATE_TX_ACTIVE = 0x05u,
} RAIL_RadioStateE_t;

typedef enum {
    RAIL_TIME_ABSOLUTE = 0,
} RAIL_TimeMode_t;

typedef enum {
    RAIL_SCHEDULED_TX_DURING_RX_POSTPONE_TX = 0,
    RAIL_SCHEDULED_TX_DURING_RX_ABORT_TX = 1,
} RAIL_ScheduledTxDuringRx_t;

typedef enum {
    RAIL_IDLE = 0,
    RAIL_IDLE_ABORT = 1,
    RAIL_IDLE_FORCE_SHUTDOWN = 2,
    RAIL_IDLE_FORCE_SHUTDOWN_CLEAR_FLAGS = 3,
} RAIL_IdleMode_t;

typedef uint8_t RAIL_StopMode_t;
#define RAIL_STOP_MODE_ACTIVE              (1u << 0)
#define RAIL_STOP_MODE_PENDING             (1u << 1)

typedef enum {
    RAIL_IEEE802154_CCA_MODE_RSSI = 0,
    RAIL_IEEE802154_CCA_MODE_SIGNAL = 1,
    RAIL_IEEE802154_CCA_MODE_SIGNAL_OR_RSSI = 2,
    RAIL_IEEE802154_CCA_MODE_SIGNAL_AND_RSSI = 3,
} RAIL_IEEE802154_CcaMode_t;

typedef enum {
    RAIL_RX_PACKET_ABORT_FORMAT = 0,
    RAIL_RX_PACKET_RECEIVING = 1,
    RAIL_RX_PACKET_READY_SUCCESS = 2,
} RAIL_RxPacketStatus_t;

typedef enum {
    RAIL_PACKET_TIME_AT_PACKET_END = 0,
} RAIL_PacketTimePosition_t;

#define RAIL_TX_OPTIONS_DEFAULT            0u
#define RAIL_RX_OPTION_STORE_CRC           (1u << 0)
#define RAIL_RX_OPTION_FAST_RX2RX          (1u << 11)
#define RAIL_RSSI_INVALID_DBM              (-128)
#define RAIL_RSSI_INVALID                  ((int16_t)(RAIL_RSSI_INVALID_DBM * 4))
#define RAIL_FIFO_THRESHOLD_DISABLED       0xFFFFu
#define RAIL_MAX_CSMA_EXPONENT             8u
#define RAIL_MAX_LBT_TRIES                 15u
#define RAIL_RX_PACKET_HANDLE_INVALID          ((RAIL_RxPacketHandle_t)0u)
#define RAIL_RX_PACKET_HANDLE_OLDEST           ((RAIL_RxPacketHandle_t)0xFFFFFFFEu)
#define RAIL_RX_PACKET_HANDLE_NEWEST           ((RAIL_RxPacketHandle_t)0xFFFFFFFDu)
#define RAIL_RX_PACKET_HANDLE_OLDEST_COMPLETE  ((RAIL_RxPacketHandle_t)0xFFFFFFFCu)

#define RAIL_EVENTS_ALL                    (~0ULL)
#define RAIL_EVENT_RX_SYNC1_DETECT         (1ULL << 0)
#define RAIL_EVENT_RX_FIFO_ALMOST_FULL     (1ULL << 1)
#define RAIL_EVENT_RX_PACKET_RECEIVED      (1ULL << 2)
#define RAIL_EVENT_RX_PACKET_ABORTED       (1ULL << 3)
#define RAIL_EVENT_RX_FRAME_ERROR          (1ULL << 4)
#define RAIL_EVENT_RX_FIFO_OVERFLOW        (1ULL << 5)
#define RAIL_EVENT_TX_PACKET_SENT          (1ULL << 6)
#define RAIL_EVENT_TX_CHANNEL_BUSY         (1ULL << 7)
#define RAIL_EVENT_TX_ABORTED              (1ULL << 8)
#define RAIL_EVENT_TX_BLOCKED              (1ULL << 9)
#define RAIL_EVENT_TX_UNDERFLOW            (1ULL << 10)
#define RAIL_EVENT_TX_SCHEDULED_TX_MISSED  (1ULL << 11)
#define RAIL_EVENT_CAL_NEEDED              (1ULL << 12)

#define RAIL_CAL_ALL                       0xFFFFFFFFu
#define RAIL_CAL_ALL_PENDING               0x00000000u

typedef void (*RAIL_EventsCallback_t)(RAIL_Handle_t railHandle, RAIL_Events_t events);

typedef struct {
    RAIL_EventsCallback_t eventsCallback;
} RAIL_Config_t;

typedef struct {
    RAIL_RadioState_t success;
    RAIL_RadioState_t error;
} RAIL_StateTransitions_t;

typedef struct {
    uint16_t idleToTx;
    uint16_t idleToRx;
    uint16_t rxToTx;
    uint16_t txToRx;
    uint16_t rxSearchTimeout;
    uint16_t txToRxSearchTimeout;
} RAIL_StateTiming_t;

typedef struct {
    bool enable;
    uint16_t ackTimeout;
    RAIL_StateTransitions_t rxTransitions;
    RAIL_StateTransitions_t txTransitions;
} RAIL_AutoAckConfig_t;

typedef struct {
    void *addresses;
    RAIL_AutoAckConfig_t ackConfig;
    RAIL_StateTiming_t timings;
    uint8_t framesMask;
    bool promiscuousMode;
    bool isPanCoordinator;
    bool defaultFramePendingInOutgoingAcks;
} RAIL_IEEE802154_Config_t;

#define RAIL_IEEE802154_ACCEPT_STANDARD_FRAMES 0x0Fu

typedef struct {
    uint8_t mode;
    uint16_t voltage;
    uint16_t rampTime;
} RAIL_TxPowerConfig_t;

typedef struct {
    RAIL_Time_t when;
    RAIL_TimeMode_t mode;
    RAIL_ScheduledTxDuringRx_t txDuringRx;
} RAIL_ScheduleTxConfig_t;

typedef struct {
    uint8_t csmaMinBoExp;
    uint8_t csmaMaxBoExp;
    uint8_t csmaTries;
    int8_t ccaThreshold;
    uint16_t ccaBackoff;
    uint16_t ccaDuration;
    uint32_t csmaTimeout;
} RAIL_CsmaConfig_t;

#define RAIL_CSMA_CONFIG_802_15_4_2003_2p4_GHz_OQPSK_CSMA { 3u, 5u, 4u, -75, 320u, 128u, 0u }
#define RAIL_CSMA_CONFIG_SINGLE_CCA { 0u, 0u, 1u, -75, 0u, 128u, 0u }

typedef struct {
    RAIL_RxPacketStatus_t packetStatus;
    uint16_t packetBytes;
    uint16_t firstPortionBytes;
    uint8_t *firstPortionData;
    uint8_t *lastPortionData;
} RAIL_RxPacketInfo_t;

typedef struct {
    RAIL_PacketTimePosition_t timePosition;
    uint16_t totalPacketBytes;
    RAIL_Time_t packetTime;
} RAIL_PacketTimeStamp_t;

typedef struct {
    RAIL_PacketTimeStamp_t timeReceived;
    int8_t rssi;
    uint8_t lqi;
    uint16_t channel;
} RAIL_RxPacketDetails_t;

/* ---- sli_protocol_crypto.h / sl_status.h ---- */
typedef uint32_t sl_status_t;
#define SL_STATUS_OK   0u
#define SL_STATUS_FAIL 1u

/* ---- Mock RAIL / PA / RADIOAES API declarations ---- */
RAIL_Handle_t RAIL_Init(RAIL_Config_t *railCfg, void *cb);
RAIL_Status_t RAIL_ConfigCal(RAIL_Handle_t handle, RAIL_CalMask_t calEnable);
RAIL_Status_t RAIL_Calibrate(RAIL_Handle_t handle, RAIL_CalValues_t *calValues, RAIL_CalMask_t calForce);
uint16_t RAIL_SetTxFifo(RAIL_Handle_t handle, uint8_t *addr, uint16_t initLength, uint16_t size);
RAIL_Status_t RAIL_IEEE802154_Init(RAIL_Handle_t handle, const RAIL_IEEE802154_Config_t *config);
RAIL_Status_t RAIL_IEEE802154_Config2p4GHzRadio(RAIL_Handle_t handle);
RAIL_Status_t RAIL_IEEE802154_ConfigCcaMode(RAIL_Handle_t handle, RAIL_IEEE802154_CcaMode_t ccaMode);
RAIL_Status_t RAIL_IEEE802154_SetPromiscuousMode(RAIL_Handle_t handle, bool enable);
void RAIL_Idle(RAIL_Handle_t handle, RAIL_IdleMode_t mode, bool wait);
RAIL_Status_t RAIL_StopTx(RAIL_Handle_t handle, RAIL_StopMode_t mode);
RAIL_TxPowerConfig_t *sl_rail_util_pa_get_tx_power_config_2p4ghz(void);
RAIL_Status_t RAIL_ConfigTxPower(RAIL_Handle_t handle, const RAIL_TxPowerConfig_t *config);
RAIL_Status_t RAIL_SetTxPowerDbm(RAIL_Handle_t handle, RAIL_TxPower_t power);
RAIL_Status_t RAIL_ConfigRxOptions(RAIL_Handle_t handle, RAIL_RxOptions_t mask, RAIL_RxOptions_t options);
uint16_t RAIL_SetRxFifoThreshold(RAIL_Handle_t handle, uint16_t threshold);
RAIL_Status_t RAIL_ConfigEvents(RAIL_Handle_t handle, RAIL_Events_t mask, RAIL_Events_t events);
RAIL_Status_t RAIL_StartRx(RAIL_Handle_t handle, uint16_t channel, const void *schedulerInfo);
RAIL_Time_t RAIL_GetTime(void);
int16_t RAIL_GetRssi(RAIL_Handle_t handle, bool wait);
RAIL_RadioState_t RAIL_GetRadioState(RAIL_Handle_t handle);
void RAIL_ResetFifo(RAIL_Handle_t handle, bool txFifo, bool rxFifo);
uint16_t RAIL_WriteTxFifo(RAIL_Handle_t handle, const uint8_t *dataPtr, uint16_t writeLength, bool reset);
RAIL_Status_t RAIL_StartTx(RAIL_Handle_t handle, uint16_t channel, RAIL_TxOptions_t options, const void *schedulerInfo);
RAIL_Status_t RAIL_StartScheduledTx(RAIL_Handle_t handle, uint16_t channel, RAIL_TxOptions_t options, const RAIL_ScheduleTxConfig_t *config, const void *schedulerInfo);
RAIL_Status_t RAIL_StartCcaCsmaTx(RAIL_Handle_t handle, uint16_t channel, RAIL_TxOptions_t options, const RAIL_CsmaConfig_t *csmaConfig, const void *schedulerInfo);
RAIL_Status_t RAIL_StartScheduledCcaCsmaTx(RAIL_Handle_t handle, uint16_t channel, RAIL_TxOptions_t options, const RAIL_ScheduleTxConfig_t *scheduleTxConfig, const RAIL_CsmaConfig_t *csmaConfig, const void *schedulerInfo);
uint16_t RAIL_GetRxFifoBytesAvailable(RAIL_Handle_t handle);
uint16_t RAIL_PeekRxPacket(RAIL_Handle_t handle, RAIL_RxPacketHandle_t packetHandle, uint8_t *pDst, uint16_t len, uint16_t offset);
RAIL_Status_t RAIL_GetRxIncomingPacketInfo(RAIL_Handle_t handle, RAIL_RxPacketInfo_t *pPacketInfo);
RAIL_RxPacketHandle_t RAIL_GetRxPacketInfo(RAIL_Handle_t handle, RAIL_RxPacketHandle_t packetHandle, RAIL_RxPacketInfo_t *pPacketInfo);
RAIL_Status_t RAIL_GetRxPacketDetailsAlt(RAIL_Handle_t handle, RAIL_RxPacketHandle_t packetHandle, RAIL_RxPacketDetails_t *pPacketDetails);
RAIL_Status_t RAIL_GetRxTimeFrameEndAlt(RAIL_Handle_t handle, RAIL_RxPacketDetails_t *pPacketDetails);
void RAIL_CopyRxPacket(uint8_t *pDest, const RAIL_RxPacketInfo_t *pPacketInfo);
RAIL_Status_t RAIL_ReleaseRxPacket(RAIL_Handle_t handle, RAIL_RxPacketHandle_t packetHandle);

sl_status_t sli_aes_crypt_ecb_radio(
    bool encrypt,
    const unsigned char *key,
    unsigned int keybits,
    const unsigned char input[16],
    volatile unsigned char output[16]);

#endif /* OPEN_MULTIPAN_MOCK_GSDK_H */
