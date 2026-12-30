#import "ble_macos.h"
#import "cnet_ble_proto.h"

#import <CoreBluetooth/CoreBluetooth.h>
#import <Foundation/Foundation.h>

#include <dispatch/dispatch.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CNET_BLE_MAX_SLOTS 8u
#ifdef CNET_PROFILE_FULL
#  define CNET_BLE_TX_CAP  32768u
#else
#  define CNET_BLE_TX_CAP  4096u
#endif
#define CNET_BLE_RX_CAP    (CNET_BLK_SIZE * 2u)
#define CNET_BLE_MAX_CACHE 32u

@class CNETBleDelegate;

typedef struct ble_conn_slot {
    ble_macos_ctx *owner;
    size_t         index;
    bool           in_use;
    bool           cb_connecting;
    bool           cb_connected;
    bool           ready;
    bool           closing;
    bool           core_owns;
    bool           tx_in_flight;
    bool           rx_retry_sched;
    uint16_t       mtu_chunk;
    cnet_addr      addr;

    uint8_t        tx_buf[CNET_BLE_TX_CAP];
    size_t         tx_head;
    size_t         tx_tail;
    size_t         tx_len;

    uint8_t        rx_pend[CNET_BLE_RX_CAP];
    size_t         rx_pend_len;
} ble_conn_slot;

typedef struct ble_adv_cache {
    bool     used;
    uuid_t   uuid;
    uint64_t last_report_ms;
    bool     had_node_id;
} ble_adv_cache;

struct ble_macos_ctx {
    ble_macos_cbs  cbs;
    void          *user;

    pthread_mutex_t mtx;
    bool            mtx_init;
    bool            stopped;
    bool            link_open;

    ble_conn_slot   slots[CNET_BLE_MAX_SLOTS];
    ble_adv_cache   adv_cache[CNET_BLE_MAX_CACHE];
    size_t          adv_rr;

    pthread_mutex_t scan_mtx;
    bool            scan_mtx_init;
    pthread_cond_t  scan_cv;
    bool            scan_cv_init;
    bool            scan_busy;
    bool            scan_done;
    bool            scan_aborted;
    cnet_status     scan_status;
    bool            scan_has_best;
    int8_t          scan_best_rssi;
    char            scan_best_addr[64];
    char            scan_best_name[64];
    uint32_t        scan_gen;

    void           *delegate_cf; /* CNETBleDelegate* retained */
};

static uint64_t mono_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000ull);
}

static size_t ring_pop(uint8_t *buf, size_t cap, size_t *head, size_t *len, uint8_t *out, size_t want)
{
    size_t take = (*len < want) ? *len : want;
    for (size_t i = 0u; i < take; i++) {
        out[i] = buf[*head];
        *head = (*head + 1u) % cap;
    }
    *len -= take;
    return take;
}

static void ring_push(uint8_t *buf, size_t cap, size_t *tail, size_t *len, const uint8_t *in, size_t n)
{
    for (size_t i = 0u; i < n; i++) {
        buf[*tail] = in[i];
        *tail = (*tail + 1u) % cap;
    }
    *len += n;
}

@interface CNETBleDelegate : NSObject <CBCentralManagerDelegate, CBPeripheralDelegate>
@property (nonatomic, assign) ble_macos_ctx *ctx;
@property (nonatomic, strong) dispatch_queue_t queue;
@property (nonatomic, strong) CBCentralManager *central;
@property (nonatomic, strong) CBUUID *svcUUID;
@property (nonatomic, strong) CBUUID *rxUUID;
@property (nonatomic, strong) CBUUID *txUUID;
@property (nonatomic, strong) NSMutableDictionary<NSUUID *, CBPeripheral *> *peripherals;
@property (nonatomic, strong) NSMutableArray<id> *slotPeriphs;
@property (nonatomic, strong) NSMutableArray<id> *slotRxChars;
@property (nonatomic, strong) NSMutableArray<id> *slotTxChars;
@property (nonatomic, assign) BOOL scanningAll;
@property (nonatomic, assign) BOOL scanningLink;
@end

static int kQueueKey = 0;

@implementation CNETBleDelegate

- (instancetype)initWithCtx:(ble_macos_ctx *)ctx
{
    self = [super init];
    if (self) {
        _ctx = ctx;
        _queue = dispatch_queue_create("com.cnet.ble.central", DISPATCH_QUEUE_SERIAL);
        dispatch_queue_set_specific(_queue, &kQueueKey, &kQueueKey, NULL);
        _svcUUID = [CBUUID UUIDWithString:@CNET_BLE_SVC_UUID_STR];
        _rxUUID = [CBUUID UUIDWithString:@CNET_BLE_RX_UUID_STR];
        _txUUID = [CBUUID UUIDWithString:@CNET_BLE_TX_UUID_STR];
        _peripherals = [[NSMutableDictionary alloc] init];
        _slotPeriphs = [[NSMutableArray alloc] initWithCapacity:CNET_BLE_MAX_SLOTS];
        _slotRxChars = [[NSMutableArray alloc] initWithCapacity:CNET_BLE_MAX_SLOTS];
        _slotTxChars = [[NSMutableArray alloc] initWithCapacity:CNET_BLE_MAX_SLOTS];
        for (size_t i = 0u; i < CNET_BLE_MAX_SLOTS; i++) {
            [_slotPeriphs addObject:[NSNull null]];
            [_slotRxChars addObject:[NSNull null]];
            [_slotTxChars addObject:[NSNull null]];
        }
        _central = [[CBCentralManager alloc] initWithDelegate:self
                                                        queue:_queue
                                                      options:@{CBCentralManagerOptionShowPowerAlertKey: @NO}];
    }
    return self;
}

- (void)logLevel:(int)lvl fmt:(NSString *)msg
{
    if (_ctx && _ctx->cbs.on_log) {
        const char *s = msg.UTF8String;
        _ctx->cbs.on_log(_ctx->user, lvl, s ? s : "");
    }
}

- (void)updateScanLockedState
{
    if (!_ctx) {
        return;
    }
    pthread_mutex_lock(&_ctx->mtx);
    BOOL stopped = _ctx->stopped;
    BOOL wantLink = _ctx->link_open;
    pthread_mutex_unlock(&_ctx->mtx);

    if (stopped || _central.state != CBManagerStatePoweredOn) {
        if (_scanningAll || _scanningLink) {
            [_central stopScan];
            _scanningAll = NO;
            _scanningLink = NO;
        }
        return;
    }

    pthread_mutex_lock(&_ctx->scan_mtx);
    BOOL wantAll = _ctx->scan_busy && !_ctx->scan_done;
    pthread_mutex_unlock(&_ctx->scan_mtx);

    if (wantAll) {
        if (!_scanningAll) {
            [_central scanForPeripheralsWithServices:nil
                                             options:@{CBCentralManagerScanOptionAllowDuplicatesKey: @YES}];
            _scanningAll = YES;
            _scanningLink = NO;
        }
        return;
    }

    if (_scanningAll) {
        [_central stopScan];
        _scanningAll = NO;
    }

    if (wantLink) {
        if (!_scanningLink) {
            [_central scanForPeripheralsWithServices:@[_svcUUID]
                                             options:@{CBCentralManagerScanOptionAllowDuplicatesKey: @YES}];
            _scanningLink = YES;
        }
    } else if (_scanningLink) {
        [_central stopScan];
        _scanningLink = NO;
    }
}

- (ssize_t)slotIndexForPeripheral:(CBPeripheral *)peripheral
{
    for (size_t i = 0u; i < CNET_BLE_MAX_SLOTS; i++) {
        id p = _slotPeriphs[i];
        if (p != [NSNull null] && [((CBPeripheral *)p).identifier isEqual:peripheral.identifier]) {
            return (ssize_t)i;
        }
    }
    return -1;
}

- (void)clearSlotCBRefs:(size_t)idx
{
    id p = _slotPeriphs[idx];
    if (p != [NSNull null]) {
        CBPeripheral *periph = (CBPeripheral *)p;
        if (periph.delegate == self) {
            periph.delegate = nil;
        }
    }
    _slotPeriphs[idx] = [NSNull null];
    _slotRxChars[idx] = [NSNull null];
    _slotTxChars[idx] = [NSNull null];
}

- (void)closeSlot:(size_t)idx reason:(cnet_status)reason
{
    if (!_ctx || idx >= CNET_BLE_MAX_SLOTS) {
        return;
    }
    ble_conn_slot *slot = &_ctx->slots[idx];
    id pObj = _slotPeriphs[idx];

    pthread_mutex_lock(&_ctx->mtx);
    bool notifyDown = slot->in_use && slot->core_owns;
    slot->ready = false;
    slot->closing = true;
    slot->tx_len = 0u;
    slot->tx_head = 0u;
    slot->tx_tail = 0u;
    slot->tx_in_flight = false;
    pthread_mutex_unlock(&_ctx->mtx);

    if (pObj != [NSNull null]) {
        CBPeripheral *periph = (CBPeripheral *)pObj;
        if (periph.state == CBPeripheralStateConnected || periph.state == CBPeripheralStateConnecting) {
            [_central cancelPeripheralConnection:periph];
            (void)notifyDown;
            (void)reason;
            return;
        }
    }

    [self clearSlotCBRefs:idx];
    pthread_mutex_lock(&_ctx->mtx);
    slot->cb_connecting = false;
    slot->cb_connected = false;
    slot->rx_pend_len = 0u;
    slot->rx_retry_sched = false;
    bool freeNow = !slot->core_owns;
    if (freeNow) {
        slot->in_use = false;
    }
    pthread_mutex_unlock(&_ctx->mtx);

    if (notifyDown && _ctx->cbs.on_conn_down) {
        _ctx->cbs.on_conn_down(_ctx->user, slot, reason);
    }
    [self updateScanLockedState];
}

- (void)writeChunk:(NSData *)chunk forSlot:(size_t)idx
{
    if (!_ctx || idx >= CNET_BLE_MAX_SLOTS) {
        return;
    }
    ble_conn_slot *slot = &_ctx->slots[idx];
    pthread_mutex_lock(&_ctx->mtx);
    bool ok = !_ctx->stopped && slot->in_use && slot->ready && !slot->closing && slot->cb_connected;
    pthread_mutex_unlock(&_ctx->mtx);
    if (!ok) {
        return;
    }
    id pObj = _slotPeriphs[idx];
    id cObj = _slotRxChars[idx];
    if (pObj == [NSNull null] || cObj == [NSNull null]) {
        [self closeSlot:idx reason:CNET_E_PEERLOST];
        return;
    }
    CBPeripheral *periph = (CBPeripheral *)pObj;
    CBCharacteristic *rxChar = (CBCharacteristic *)cObj;
    [periph writeValue:chunk forCharacteristic:rxChar type:CBCharacteristicWriteWithResponse];
}

- (void)cancelSlot:(size_t)idx
{
    if (!_ctx || idx >= CNET_BLE_MAX_SLOTS) {
        return;
    }
    id pObj = _slotPeriphs[idx];
    if (pObj != [NSNull null]) {
        CBPeripheral *periph = (CBPeripheral *)pObj;
        if (periph.state == CBPeripheralStateConnected || periph.state == CBPeripheralStateConnecting) {
            [_central cancelPeripheralConnection:periph];
            return;
        }
    }
    [self clearSlotCBRefs:idx];
    ble_conn_slot *slot = &_ctx->slots[idx];
    pthread_mutex_lock(&_ctx->mtx);
    slot->cb_connecting = false;
    slot->cb_connected = false;
    slot->rx_pend_len = 0u;
    slot->rx_retry_sched = false;
    if (!slot->core_owns) {
        slot->in_use = false;
    }
    pthread_mutex_unlock(&_ctx->mtx);
}

- (void)connectPeer:(cnet_addr)peer
{
    if (!_ctx || peer.kind != CNET_BLE_ADDR_KIND || peer.len != 16u) {
        return;
    }
    pthread_mutex_lock(&_ctx->mtx);
    bool stopped = _ctx->stopped || !_ctx->link_open;
    pthread_mutex_unlock(&_ctx->mtx);
    if (stopped || _central.state != CBManagerStatePoweredOn) {
        return;
    }

    NSUUID *uuid = [[NSUUID alloc] initWithUUIDBytes:peer.bytes];
    CBPeripheral *periph = _peripherals[uuid];
    if (!periph) {
        NSArray<CBPeripheral *> *known = [_central retrievePeripheralsWithIdentifiers:@[uuid]];
        if (known.count > 0) {
            periph = known.firstObject;
            _peripherals[uuid] = periph;
        }
    }
    if (!periph) {
        [self logLevel:1 fmt:[NSString stringWithFormat:@"ble peripheral %@ not found", uuid.UUIDString]];
        return;
    }

    pthread_mutex_lock(&_ctx->mtx);
    for (size_t i = 0u; i < CNET_BLE_MAX_SLOTS; i++) {
        ble_conn_slot *s = &_ctx->slots[i];
        if (s->in_use && (s->cb_connecting || s->cb_connected) &&
            s->addr.len == 16u && memcmp(s->addr.bytes, peer.bytes, 16u) == 0) {
            pthread_mutex_unlock(&_ctx->mtx);
            return;
        }
    }
    ssize_t found = -1;
    for (size_t i = 0u; i < CNET_BLE_MAX_SLOTS; i++) {
        if (!_ctx->slots[i].in_use) {
            found = (ssize_t)i;
            break;
        }
    }
    if (found < 0) {
        pthread_mutex_unlock(&_ctx->mtx);
        [self logLevel:1 fmt:@"ble connection slots full"];
        return;
    }
    size_t idx = (size_t)found;
    ble_conn_slot *slot = &_ctx->slots[idx];
    uint8_t *rx_keep = slot->rx_pend;
    (void)rx_keep;
    slot->in_use = true;
    slot->cb_connecting = true;
    slot->cb_connected = false;
    slot->ready = false;
    slot->closing = false;
    slot->core_owns = false;
    slot->tx_in_flight = false;
    slot->rx_retry_sched = false;
    slot->tx_head = 0u;
    slot->tx_tail = 0u;
    slot->tx_len = 0u;
    slot->rx_pend_len = 0u;
    slot->mtu_chunk = 20u;
    slot->addr = peer;
    pthread_mutex_unlock(&_ctx->mtx);

    _slotPeriphs[idx] = periph;
    _slotRxChars[idx] = [NSNull null];
    _slotTxChars[idx] = [NSNull null];
    periph.delegate = self;

    [self logLevel:2 fmt:[NSString stringWithFormat:@"ble connecting %s (%@)",
                          peer.name[0] ? peer.name : "peer", uuid.UUIDString]];
    [_central connectPeripheral:periph options:nil];
}

- (void)flushRxSlot:(size_t)idx
{
    if (!_ctx || idx >= CNET_BLE_MAX_SLOTS) {
        return;
    }
    ble_conn_slot *slot = &_ctx->slots[idx];
    slot->rx_retry_sched = false;

    while (slot->rx_pend_len > 0u) {
        pthread_mutex_lock(&_ctx->mtx);
        bool ok = !_ctx->stopped && slot->in_use && slot->ready && !slot->closing;
        pthread_mutex_unlock(&_ctx->mtx);
        if (!ok) {
            slot->rx_pend_len = 0u;
            return;
        }
        size_t take = (slot->rx_pend_len > (size_t)CNET_BLK_SIZE) ? (size_t)CNET_BLK_SIZE : slot->rx_pend_len;
        cnet_status st = _ctx->cbs.on_rx ? _ctx->cbs.on_rx(_ctx->user, slot, slot->rx_pend, take) : CNET_E_STATE;
        if (st == CNET_OK) {
            if (take < slot->rx_pend_len) {
                memmove(slot->rx_pend, slot->rx_pend + take, slot->rx_pend_len - take);
            }
            slot->rx_pend_len -= take;
        } else if (st == CNET_E_BUSY) {
            slot->rx_retry_sched = true;
            __weak CNETBleDelegate *weakSelf = self;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_MSEC)), _queue, ^{
                __strong CNETBleDelegate *strongSelf = weakSelf;
                if (strongSelf) {
                    [strongSelf flushRxSlot:idx];
                }
            });
            return;
        } else {
            slot->rx_pend_len = 0u;
            return;
        }
    }
}

- (void)finishScanWithToken:(uint32_t)tok status:(cnet_status)st
{
    if (!_ctx) {
        return;
    }
    bool woke = false;
    pthread_mutex_lock(&_ctx->scan_mtx);
    if (_ctx->scan_busy && !_ctx->scan_done && _ctx->scan_gen == tok) {
        _ctx->scan_done = true;
        _ctx->scan_status = _ctx->scan_has_best ? CNET_OK : st;
        pthread_cond_broadcast(&_ctx->scan_cv);
        woke = true;
    }
    pthread_mutex_unlock(&_ctx->scan_mtx);
    if (woke) {
        [self updateScanLockedState];
    }
}

- (void)shutdown
{
    if (!_ctx) {
        return;
    }
    if (_scanningAll || _scanningLink) {
        [_central stopScan];
        _scanningAll = NO;
        _scanningLink = NO;
    }
    _central.delegate = nil;

    for (size_t i = 0u; i < CNET_BLE_MAX_SLOTS; i++) {
        id pObj = _slotPeriphs[i];
        if (pObj != [NSNull null]) {
            CBPeripheral *periph = (CBPeripheral *)pObj;
            periph.delegate = nil;
            if (periph.state == CBPeripheralStateConnected || periph.state == CBPeripheralStateConnecting) {
                [_central cancelPeripheralConnection:periph];
            }
        }
        [self clearSlotCBRefs:i];
        _ctx->slots[i].in_use = false;
        _ctx->slots[i].ready = false;
        _ctx->slots[i].cb_connecting = false;
        _ctx->slots[i].cb_connected = false;
    }

    pthread_mutex_lock(&_ctx->scan_mtx);
    _ctx->scan_aborted = true;
    _ctx->scan_done = true;
    _ctx->scan_status = CNET_E_GONE;
    pthread_cond_broadcast(&_ctx->scan_cv);
    pthread_mutex_unlock(&_ctx->scan_mtx);
}

#pragma mark - CBCentralManagerDelegate

- (void)centralManagerDidUpdateState:(CBCentralManager *)central
{
    if (!_ctx) {
        return;
    }
    [self logLevel:2 fmt:[NSString stringWithFormat:@"CoreBluetooth state=%ld", (long)central.state]];
    if (central.state == CBManagerStatePoweredOn) {
        [self updateScanLockedState];
    } else if (central.state == CBManagerStatePoweredOff ||
               central.state == CBManagerStateUnauthorized ||
               central.state == CBManagerStateUnsupported) {
        [self updateScanLockedState];
        cnet_status err = (central.state == CBManagerStateUnauthorized) ? CNET_E_PERM :
                          (central.state == CBManagerStateUnsupported) ? CNET_E_UNSUPPORTED : CNET_E_IO;
        pthread_mutex_lock(&_ctx->scan_mtx);
        uint32_t tok = _ctx->scan_gen;
        bool needFail = _ctx->scan_busy && !_ctx->scan_done;
        pthread_mutex_unlock(&_ctx->scan_mtx);
        if (needFail) {
            [self finishScanWithToken:tok status:err];
        }
    }
}

- (void)centralManager:(CBCentralManager *)central
 didDiscoverPeripheral:(CBPeripheral *)peripheral
     advertisementData:(NSDictionary<NSString *, id> *)advertisementData
                  RSSI:(NSNumber *)RSSI
{
    (void)central;
    if (!_ctx) {
        return;
    }
    pthread_mutex_lock(&_ctx->mtx);
    bool stopped = _ctx->stopped;
    bool linkOpen = _ctx->link_open;
    pthread_mutex_unlock(&_ctx->mtx);
    if (stopped) {
        return;
    }

    int8_t rssiVal = (RSSI && RSSI.intValue != 127) ? (int8_t)RSSI.intValue : (int8_t)-127;
    NSString *advName = advertisementData[CBAdvertisementDataLocalNameKey];
    if (!advName || advName.length == 0) {
        advName = peripheral.name;
    }

    /* Update active scan op result if running */
    pthread_mutex_lock(&_ctx->scan_mtx);
    if (_ctx->scan_busy && !_ctx->scan_done) {
        bool take = !_ctx->scan_has_best;
        if (!take) {
            bool curNamed = (_ctx->scan_best_name[0] != '\0');
            bool newNamed = (advName && advName.length > 0);
            if ((!curNamed && newNamed) ||
                ((curNamed == newNamed) && rssiVal > _ctx->scan_best_rssi)) {
                take = true;
            }
        }
        if (take) {
            _ctx->scan_has_best = true;
            _ctx->scan_best_rssi = rssiVal;
            const char *ustr = peripheral.identifier.UUIDString.UTF8String;
            snprintf(_ctx->scan_best_addr, sizeof(_ctx->scan_best_addr), "%s", ustr ? ustr : "");
            const char *nstr = advName ? advName.UTF8String : "";
            snprintf(_ctx->scan_best_name, sizeof(_ctx->scan_best_name), "%s", nstr ? nstr : "");
        }
    }
    pthread_mutex_unlock(&_ctx->scan_mtx);

    if (!linkOpen) {
        return;
    }

    NSArray<CBUUID *> *svcs = advertisementData[CBAdvertisementDataServiceUUIDsKey];
    BOOL matchesSvc = NO;
    for (CBUUID *u in svcs) {
        if ([u isEqual:_svcUUID]) {
            matchesSvc = YES;
            break;
        }
    }
    if (!matchesSvc) {
        return;
    }

    NSData *mfg = advertisementData[CBAdvertisementDataManufacturerDataKey];
    if (!mfg || mfg.length < (NSUInteger)(2u + CNET_NODE_ID_LEN)) {
        return;
    }
    const uint8_t *mb = (const uint8_t *)mfg.bytes;
    uint16_t company = (uint16_t)mb[0] | ((uint16_t)mb[1] << 8u);
    if (company != CNET_BLE_MFG_COMPANY_ID) {
        return;
    }

    _peripherals[peripheral.identifier] = peripheral;

    /* Skip reporting if this peripheral is already connecting or connected */
    uuid_t ubytes;
    [peripheral.identifier getUUIDBytes:ubytes];

    pthread_mutex_lock(&_ctx->mtx);
    for (size_t i = 0u; i < CNET_BLE_MAX_SLOTS; i++) {
        ble_conn_slot *s = &_ctx->slots[i];
        if (s->in_use && (s->cb_connecting || s->cb_connected) &&
            s->addr.len == 16u && memcmp(s->addr.bytes, ubytes, 16u) == 0) {
            pthread_mutex_unlock(&_ctx->mtx);
            return;
        }
    }
    pthread_mutex_unlock(&_ctx->mtx);

    uint64_t now = mono_now_ms();
    ble_adv_cache *ce = NULL;
    for (size_t i = 0u; i < CNET_BLE_MAX_CACHE; i++) {
        if (_ctx->adv_cache[i].used && memcmp(_ctx->adv_cache[i].uuid, ubytes, 16u) == 0) {
            ce = &_ctx->adv_cache[i];
            break;
        }
    }
    if (ce && (now - ce->last_report_ms) < 2000ull) {
        return;
    }
    if (!ce) {
        ce = &_ctx->adv_cache[_ctx->adv_rr % CNET_BLE_MAX_CACHE];
        _ctx->adv_rr++;
        memset(ce, 0, sizeof(*ce));
        ce->used = true;
        memcpy(ce->uuid, ubytes, 16u);
    }
    bool firstSeen = !ce->had_node_id;
    ce->had_node_id = true;
    ce->last_report_ms = now;

    cnet_addr addr;
    memset(&addr, 0, sizeof(addr));
    addr.kind = CNET_BLE_ADDR_KIND;
    addr.len = 16u;
    memcpy(addr.bytes, ubytes, 16u);
    addr.has_node_id = true;
    memcpy(addr.node_id, mb + 2u, CNET_NODE_ID_LEN);
    if (advName && advName.length > 0) {
        const char *ns = advName.UTF8String;
        if (ns) {
            snprintf(addr.name, sizeof(addr.name), "%s", ns);
        }
    }

    if (firstSeen) {
        [self logLevel:2 fmt:[NSString stringWithFormat:@"ble discovered %s rssi=%d",
                              addr.name[0] ? addr.name : "peer", (int)rssiVal]];
    }
    if (_ctx->cbs.on_peer_found) {
        _ctx->cbs.on_peer_found(_ctx->user, &addr);
    }
}

- (void)centralManager:(CBCentralManager *)central didConnectPeripheral:(CBPeripheral *)peripheral
{
    (void)central;
    ssize_t sidx = [self slotIndexForPeripheral:peripheral];
    if (sidx < 0) {
        [_central cancelPeripheralConnection:peripheral];
        return;
    }
    size_t idx = (size_t)sidx;
    [self logLevel:2 fmt:@"ble connected, discovering CNET GATT service"];
    [peripheral discoverServices:@[_svcUUID]];
    (void)idx;
}

- (void)centralManager:(CBCentralManager *)central
didFailToConnectPeripheral:(CBPeripheral *)peripheral
                     error:(NSError *)error
{
    (void)central;
    ssize_t sidx = [self slotIndexForPeripheral:peripheral];
    [self logLevel:1 fmt:[NSString stringWithFormat:@"ble connect failed: %@",
                          error ? error.localizedDescription : @"unknown"]];
    if (sidx >= 0) {
        [self closeSlot:(size_t)sidx reason:CNET_E_IO];
    }
}

- (void)centralManager:(CBCentralManager *)central
didDisconnectPeripheral:(CBPeripheral *)peripheral
                 error:(NSError *)error
{
    (void)central;
    ssize_t sidx = [self slotIndexForPeripheral:peripheral];
    [self logLevel:1 fmt:[NSString stringWithFormat:@"ble disconnected: %@",
                          error ? error.localizedDescription : @"closed"]];
    if (sidx < 0) {
        return;
    }
    size_t idx = (size_t)sidx;
    ble_conn_slot *slot = &_ctx->slots[idx];

    [self clearSlotCBRefs:idx];

    pthread_mutex_lock(&_ctx->mtx);
    bool notifyDown = slot->in_use && slot->core_owns;
    slot->ready = false;
    slot->closing = true;
    slot->cb_connecting = false;
    slot->cb_connected = false;
    slot->tx_len = 0u;
    slot->tx_head = 0u;
    slot->tx_tail = 0u;
    slot->tx_in_flight = false;
    slot->rx_pend_len = 0u;
    slot->rx_retry_sched = false;
    if (!slot->core_owns) {
        slot->in_use = false;
    }
    pthread_mutex_unlock(&_ctx->mtx);

    if (notifyDown && _ctx->cbs.on_conn_down) {
        _ctx->cbs.on_conn_down(_ctx->user, slot, CNET_E_PEERLOST);
    }
    [self updateScanLockedState];
}

#pragma mark - CBPeripheralDelegate

- (void)peripheral:(CBPeripheral *)peripheral didDiscoverServices:(NSError *)error
{
    ssize_t sidx = [self slotIndexForPeripheral:peripheral];
    if (sidx < 0) {
        return;
    }
    size_t idx = (size_t)sidx;
    if (error) {
        [self logLevel:1 fmt:[NSString stringWithFormat:@"ble service discovery failed: %@", error.localizedDescription]];
        [self closeSlot:idx reason:CNET_E_IO];
        return;
    }
    CBService *found = nil;
    for (CBService *svc in peripheral.services) {
        if ([svc.UUID isEqual:_svcUUID]) {
            found = svc;
            break;
        }
    }
    if (!found) {
        [self logLevel:1 fmt:@"ble CNET GATT service missing"];
        [self closeSlot:idx reason:CNET_E_PROTO];
        return;
    }
    [peripheral discoverCharacteristics:@[_rxUUID, _txUUID] forService:found];
}

- (void)peripheral:(CBPeripheral *)peripheral
didDiscoverCharacteristicsForService:(CBService *)service
                               error:(NSError *)error
{
    ssize_t sidx = [self slotIndexForPeripheral:peripheral];
    if (sidx < 0) {
        return;
    }
    size_t idx = (size_t)sidx;
    if (error) {
        [self logLevel:1 fmt:[NSString stringWithFormat:@"ble char discovery failed: %@", error.localizedDescription]];
        [self closeSlot:idx reason:CNET_E_IO];
        return;
    }
    CBCharacteristic *rxChar = nil;
    CBCharacteristic *txChar = nil;
    for (CBCharacteristic *c in service.characteristics) {
        if ([c.UUID isEqual:_rxUUID]) {
            rxChar = c;
        } else if ([c.UUID isEqual:_txUUID]) {
            txChar = c;
        }
    }
    if (!rxChar || !txChar) {
        [self logLevel:1 fmt:@"ble CNET RX/TX characteristics missing"];
        [self closeSlot:idx reason:CNET_E_PROTO];
        return;
    }

    _slotRxChars[idx] = rxChar;
    _slotTxChars[idx] = txChar;

    NSUInteger maxW = [peripheral maximumWriteValueLengthForType:CBCharacteristicWriteWithResponse];
    if (maxW < 20u) {
        maxW = 20u;
    } else if (maxW > CNET_BLE_MAX_CHUNK) {
        maxW = CNET_BLE_MAX_CHUNK;
    }
    pthread_mutex_lock(&_ctx->mtx);
    _ctx->slots[idx].mtu_chunk = (uint16_t)maxW;
    pthread_mutex_unlock(&_ctx->mtx);

    [self logLevel:2 fmt:[NSString stringWithFormat:@"ble chars ready (max_write=%u), enabling notify",
                          (unsigned)maxW]];
    [peripheral setNotifyValue:YES forCharacteristic:txChar];
}

- (void)peripheral:(CBPeripheral *)peripheral
didUpdateNotificationStateForCharacteristic:(CBCharacteristic *)characteristic
             error:(NSError *)error
{
    ssize_t sidx = [self slotIndexForPeripheral:peripheral];
    if (sidx < 0 || ![characteristic.UUID isEqual:_txUUID]) {
        return;
    }
    size_t idx = (size_t)sidx;
    if (error || !characteristic.isNotifying) {
        [self logLevel:1 fmt:[NSString stringWithFormat:@"ble notify enable failed: %@",
                              error ? error.localizedDescription : @"notifying=NO"]];
        [self closeSlot:idx reason:CNET_E_IO];
        return;
    }

    ble_conn_slot *slot = &_ctx->slots[idx];
    pthread_mutex_lock(&_ctx->mtx);
    if (_ctx->stopped || !slot->in_use || slot->closing || slot->ready) {
        pthread_mutex_unlock(&_ctx->mtx);
        return;
    }
    slot->cb_connecting = false;
    slot->cb_connected = true;
    slot->ready = true;
    cnet_addr remote = slot->addr;
    pthread_mutex_unlock(&_ctx->mtx);

    [self logLevel:2 fmt:[NSString stringWithFormat:@"ble link up with %s",
                          remote.name[0] ? remote.name : "peer"]];

    cnet_status upst = _ctx->cbs.on_conn_up ? _ctx->cbs.on_conn_up(_ctx->user, slot, true, &remote) : CNET_E_INVAL;
    if (upst == CNET_OK) {
        pthread_mutex_lock(&_ctx->mtx);
        slot->core_owns = true;
        pthread_mutex_unlock(&_ctx->mtx);
    } else {
        [self closeSlot:idx reason:upst];
    }
}

- (void)peripheral:(CBPeripheral *)peripheral
didUpdateValueForCharacteristic:(CBCharacteristic *)characteristic
             error:(NSError *)error
{
    if (![characteristic.UUID isEqual:_txUUID]) {
        return;
    }
    ssize_t sidx = [self slotIndexForPeripheral:peripheral];
    if (sidx < 0) {
        return;
    }
    size_t idx = (size_t)sidx;
    if (error) {
        [self logLevel:1 fmt:[NSString stringWithFormat:@"ble rx notify error: %@", error.localizedDescription]];
        [self closeSlot:idx reason:CNET_E_IO];
        return;
    }
    NSData *val = characteristic.value;
    if (!val || val.length == 0) {
        return;
    }
    ble_conn_slot *slot = &_ctx->slots[idx];
    if (slot->rx_pend_len + val.length > sizeof(slot->rx_pend)) {
        [self logLevel:0 fmt:@"ble rx buffer overflow"];
        [self closeSlot:idx reason:CNET_E_OVERFLOW];
        return;
    }
    memcpy(slot->rx_pend + slot->rx_pend_len, val.bytes, val.length);
    slot->rx_pend_len += val.length;
    [self flushRxSlot:idx];
}

- (void)peripheral:(CBPeripheral *)peripheral
didWriteValueForCharacteristic:(CBCharacteristic *)characteristic
                         error:(NSError *)error
{
    if (![characteristic.UUID isEqual:_rxUUID]) {
        return;
    }
    ssize_t sidx = [self slotIndexForPeripheral:peripheral];
    if (sidx < 0) {
        return;
    }
    size_t idx = (size_t)sidx;
    if (error) {
        [self logLevel:1 fmt:[NSString stringWithFormat:@"ble write failed: %@", error.localizedDescription]];
        [self closeSlot:idx reason:CNET_E_IO];
        return;
    }

    ble_conn_slot *slot = &_ctx->slots[idx];
    uint8_t chunk[CNET_BLE_MAX_CHUNK];
    size_t clen = 0u;

    pthread_mutex_lock(&_ctx->mtx);
    if (_ctx->stopped || !slot->in_use || !slot->ready || slot->closing || !slot->cb_connected ||
        slot->tx_len == 0u) {
        slot->tx_in_flight = false;
        pthread_mutex_unlock(&_ctx->mtx);
        return;
    }
    size_t want = slot->mtu_chunk ? (size_t)slot->mtu_chunk : 20u;
    if (want > sizeof(chunk)) {
        want = sizeof(chunk);
    }
    clen = ring_pop(slot->tx_buf, CNET_BLE_TX_CAP, &slot->tx_head, &slot->tx_len, chunk, want);
    slot->tx_in_flight = (clen > 0u);
    pthread_mutex_unlock(&_ctx->mtx);

    if (clen > 0u) {
        NSData *nextData = [NSData dataWithBytes:chunk length:clen];
        [peripheral writeValue:nextData forCharacteristic:characteristic type:CBCharacteristicWriteWithResponse];
    }
}

@end

/* ---------------- C API wrapper ---------------- */

static CNETBleDelegate *get_del(ble_macos_ctx *ctx)
{
    return (ctx && ctx->delegate_cf) ? (__bridge CNETBleDelegate *)ctx->delegate_cf : nil;
}

ble_macos_ctx *ble_macos_create(const ble_macos_cbs *cbs, void *user)
{
    if (!cbs) {
        return NULL;
    }
    ble_macos_ctx *ctx = (ble_macos_ctx *)calloc(1u, sizeof(*ctx));
    if (!ctx) {
        return NULL;
    }
    ctx->cbs = *cbs;
    ctx->user = user;
    for (size_t i = 0u; i < CNET_BLE_MAX_SLOTS; i++) {
        ctx->slots[i].owner = ctx;
        ctx->slots[i].index = i;
    }
    if (pthread_mutex_init(&ctx->mtx, NULL) != 0) {
        free(ctx);
        return NULL;
    }
    ctx->mtx_init = true;
    if (pthread_mutex_init(&ctx->scan_mtx, NULL) != 0) {
        pthread_mutex_destroy(&ctx->mtx);
        free(ctx);
        return NULL;
    }
    ctx->scan_mtx_init = true;
    if (pthread_cond_init(&ctx->scan_cv, NULL) != 0) {
        pthread_mutex_destroy(&ctx->scan_mtx);
        pthread_mutex_destroy(&ctx->mtx);
        free(ctx);
        return NULL;
    }
    ctx->scan_cv_init = true;

    @autoreleasepool {
        CNETBleDelegate *del = [[CNETBleDelegate alloc] initWithCtx:ctx];
        if (!del) {
            ble_macos_destroy(ctx);
            return NULL;
        }
        ctx->delegate_cf = (__bridge_retained void *)del;
    }
    return ctx;
}

void ble_macos_destroy(ble_macos_ctx *ctx)
{
    if (!ctx) {
        return;
    }
    pthread_mutex_lock(&ctx->mtx);
    ctx->stopped = true;
    ctx->link_open = false;
    pthread_mutex_unlock(&ctx->mtx);

    CNETBleDelegate *del = get_del(ctx);
    if (del) {
        if (dispatch_get_specific(&kQueueKey) == &kQueueKey) {
            [del shutdown];
        } else {
            dispatch_sync(del.queue, ^{
                [del shutdown];
            });
        }
        CFRelease(ctx->delegate_cf);
        ctx->delegate_cf = NULL;
    }
    if (ctx->scan_cv_init) {
        pthread_cond_destroy(&ctx->scan_cv);
    }
    if (ctx->scan_mtx_init) {
        pthread_mutex_destroy(&ctx->scan_mtx);
    }
    if (ctx->mtx_init) {
        pthread_mutex_destroy(&ctx->mtx);
    }
    free(ctx);
}

cnet_status ble_macos_start_link(ble_macos_ctx *ctx)
{
    if (!ctx) {
        return CNET_E_INVAL;
    }
    pthread_mutex_lock(&ctx->mtx);
    if (ctx->stopped) {
        pthread_mutex_unlock(&ctx->mtx);
        return CNET_E_STATE;
    }
    ctx->link_open = true;
    pthread_mutex_unlock(&ctx->mtx);

    CNETBleDelegate *del = get_del(ctx);
    if (del) {
        dispatch_async(del.queue, ^{
            [del updateScanLockedState];
        });
    }
    return CNET_OK;
}

void ble_macos_stop_link(ble_macos_ctx *ctx)
{
    if (!ctx) {
        return;
    }
    pthread_mutex_lock(&ctx->mtx);
    ctx->link_open = false;
    pthread_mutex_unlock(&ctx->mtx);

    CNETBleDelegate *del = get_del(ctx);
    if (del) {
        dispatch_async(del.queue, ^{
            [del updateScanLockedState];
            for (size_t i = 0u; i < CNET_BLE_MAX_SLOTS; i++) {
                if (del.slotPeriphs[i] != [NSNull null]) {
                    [del cancelSlot:i];
                }
            }
        });
    }
}

cnet_status ble_macos_connect(ble_macos_ctx *ctx, const cnet_addr *peer)
{
    if (!ctx || !peer || peer->kind != CNET_BLE_ADDR_KIND || peer->len != 16u) {
        return CNET_E_INVAL;
    }
    pthread_mutex_lock(&ctx->mtx);
    bool stopped = ctx->stopped || !ctx->link_open;
    pthread_mutex_unlock(&ctx->mtx);
    if (stopped) {
        return CNET_E_STATE;
    }
    CNETBleDelegate *del = get_del(ctx);
    if (!del) {
        return CNET_E_STATE;
    }
    cnet_addr copy = *peer;
    dispatch_async(del.queue, ^{
        [del connectPeer:copy];
    });
    return CNET_OK;
}

size_t ble_macos_writable(void *conn)
{
    if (!conn) {
        return 0u;
    }
    ble_conn_slot *slot = (ble_conn_slot *)conn;
    ble_macos_ctx *ctx = slot->owner;
    if (!ctx || slot < &ctx->slots[0] || slot >= &ctx->slots[CNET_BLE_MAX_SLOTS]) {
        return 0u;
    }
    size_t avail = 0u;
    pthread_mutex_lock(&ctx->mtx);
    if (!ctx->stopped && slot->in_use && slot->ready && !slot->closing && slot->cb_connected &&
        slot->tx_len < CNET_BLE_TX_CAP) {
        avail = CNET_BLE_TX_CAP - slot->tx_len;
    }
    pthread_mutex_unlock(&ctx->mtx);
    return avail;
}

cnet_status ble_macos_send(void *conn, const uint8_t *data, size_t n)
{
    if (!conn || (!data && n > 0u)) {
        return CNET_E_INVAL;
    }
    ble_conn_slot *slot = (ble_conn_slot *)conn;
    ble_macos_ctx *ctx = slot->owner;
    if (!ctx || slot < &ctx->slots[0] || slot >= &ctx->slots[CNET_BLE_MAX_SLOTS]) {
        return CNET_E_INVAL;
    }
    if (n == 0u) {
        return CNET_OK;
    }
    if (n > CNET_BLE_TX_CAP) {
        return CNET_E_OVERFLOW;
    }

    uint8_t chunk[CNET_BLE_MAX_CHUNK];
    size_t clen = 0u;
    size_t idx = slot->index;

    pthread_mutex_lock(&ctx->mtx);
    if (ctx->stopped || !slot->in_use || !slot->ready || slot->closing || !slot->cb_connected) {
        pthread_mutex_unlock(&ctx->mtx);
        return CNET_E_PEERLOST;
    }
    if (slot->tx_len + n > CNET_BLE_TX_CAP) {
        pthread_mutex_unlock(&ctx->mtx);
        return CNET_E_BUSY;
    }
    ring_push(slot->tx_buf, CNET_BLE_TX_CAP, &slot->tx_tail, &slot->tx_len, data, n);
    if (!slot->tx_in_flight) {
        size_t want = slot->mtu_chunk ? (size_t)slot->mtu_chunk : 20u;
        if (want > sizeof(chunk)) {
            want = sizeof(chunk);
        }
        clen = ring_pop(slot->tx_buf, CNET_BLE_TX_CAP, &slot->tx_head, &slot->tx_len, chunk, want);
        slot->tx_in_flight = (clen > 0u);
    }
    pthread_mutex_unlock(&ctx->mtx);

    if (clen > 0u) {
        CNETBleDelegate *del = get_del(ctx);
        if (!del) {
            return CNET_E_PEERLOST;
        }
        NSData *cdata = [NSData dataWithBytes:chunk length:clen];
        dispatch_async(del.queue, ^{
            [del writeChunk:cdata forSlot:idx];
        });
    }
    return CNET_OK;
}

void ble_macos_disconnect(void *conn)
{
    if (!conn) {
        return;
    }
    ble_conn_slot *slot = (ble_conn_slot *)conn;
    ble_macos_ctx *ctx = slot->owner;
    if (!ctx || slot < &ctx->slots[0] || slot >= &ctx->slots[CNET_BLE_MAX_SLOTS]) {
        return;
    }
    size_t idx = slot->index;
    bool needCancel = false;

    pthread_mutex_lock(&ctx->mtx);
    slot->core_owns = false;
    slot->closing = true;
    slot->ready = false;
    slot->tx_len = 0u;
    slot->tx_head = 0u;
    slot->tx_tail = 0u;
    slot->tx_in_flight = false;
    if (slot->cb_connecting || slot->cb_connected) {
        needCancel = true;
    } else {
        slot->in_use = false;
    }
    pthread_mutex_unlock(&ctx->mtx);

    if (needCancel) {
        CNETBleDelegate *del = get_del(ctx);
        if (del) {
            dispatch_async(del.queue, ^{
                [del cancelSlot:idx];
            });
        }
    }
}

cnet_status ble_macos_scan(ble_macos_ctx *ctx, uint16_t duration_ms,
                           char *addr_out, size_t addr_cap,
                           int8_t *rssi_out,
                           char *name_out, size_t name_cap,
                           uint8_t *addr_type_out)
{
    if (!ctx || !addr_out || addr_cap == 0u || !rssi_out || !name_out || name_cap == 0u) {
        return CNET_E_INVAL;
    }
    if (addr_type_out) {
        *addr_type_out = 0u;
    }
    CNETBleDelegate *del = get_del(ctx);
    if (!del) {
        return CNET_E_UNSUPPORTED;
    }
    if (duration_ms == 0u) {
        duration_ms = 1500u;
    } else if (duration_ms > 10000u) {
        duration_ms = 10000u;
    }

    pthread_mutex_lock(&ctx->scan_mtx);
    if (ctx->scan_aborted) {
        pthread_mutex_unlock(&ctx->scan_mtx);
        return CNET_E_GONE;
    }
    if (ctx->scan_busy) {
        pthread_mutex_unlock(&ctx->scan_mtx);
        return CNET_E_BUSY;
    }
    ctx->scan_busy = true;
    ctx->scan_done = false;
    ctx->scan_status = CNET_E_NOENT;
    ctx->scan_has_best = false;
    ctx->scan_best_rssi = -127;
    ctx->scan_best_addr[0] = '\0';
    ctx->scan_best_name[0] = '\0';
    uint32_t tok = ++ctx->scan_gen;
    pthread_mutex_unlock(&ctx->scan_mtx);

    dispatch_async(del.queue, ^{
        if (del.central.state == CBManagerStatePoweredOff ||
            del.central.state == CBManagerStateUnauthorized ||
            del.central.state == CBManagerStateUnsupported) {
            cnet_status err = (del.central.state == CBManagerStateUnauthorized) ? CNET_E_PERM :
                              (del.central.state == CBManagerStateUnsupported) ? CNET_E_UNSUPPORTED : CNET_E_IO;
            [del finishScanWithToken:tok status:err];
            return;
        }
        [del updateScanLockedState];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)duration_ms * NSEC_PER_MSEC),
                       del.queue, ^{
            [del finishScanWithToken:tok status:CNET_E_NOENT];
        });
    });

    pthread_mutex_lock(&ctx->scan_mtx);
    while (!ctx->scan_done && !ctx->scan_aborted) {
        pthread_cond_wait(&ctx->scan_cv, &ctx->scan_mtx);
    }
    cnet_status st = ctx->scan_aborted ? CNET_E_GONE : ctx->scan_status;
    if (st == CNET_OK && ctx->scan_has_best) {
        snprintf(addr_out, addr_cap, "%s", ctx->scan_best_addr);
        *rssi_out = ctx->scan_best_rssi;
        snprintf(name_out, name_cap, "%s", ctx->scan_best_name);
    }
    ctx->scan_busy = false;
    pthread_mutex_unlock(&ctx->scan_mtx);

    return st;
}
