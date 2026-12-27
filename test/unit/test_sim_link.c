#include "unity.h"
#include "cnet/cnet_pal.h"
#include "cnet/cnet_pool.h"
#include "cnet_pal_sim.h"
#include "sim_link.h"

#include <string.h>

void setUp(void)
{
    cnet_pal_sim_reset();
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_pool_init());
}

void tearDown(void)
{
    cnet_pool_deinit();
}

static void test_sim_pal_determinism(void)
{
    const uint8_t script[] = {0x11, 0x22, 0x33, 0x44};
    uint8_t a[16], b[16];

    cnet_pal_sim_set_random(script, sizeof(script));
    cnet_pal_random(a, sizeof(a));

    cnet_pal_sim_reset();
    cnet_pal_sim_set_random(script, sizeof(script));
    cnet_pal_random(b, sizeof(b));

    TEST_ASSERT_EQUAL_UINT8_ARRAY(script, a, sizeof(script));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(a, b, sizeof(a));

    cnet_pal_sim_advance(250u);
    TEST_ASSERT_EQUAL_UINT32(250u, cnet_pal_now_ms());
    TEST_ASSERT_EQUAL_UINT64(250000ull, cnet_pal_now_us());

    const uint8_t id[CNET_NODE_ID_LEN] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t id_out[CNET_NODE_ID_LEN];
    char name_out[CNET_NAME_MAX + 1];
    cnet_pal_sim_set_identity(id, "esp32-test");
    cnet_pal_node_id(id_out);
    cnet_pal_default_name(name_out);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(id, id_out, CNET_NODE_ID_LEN);
    TEST_ASSERT_EQUAL_STRING("esp32-test", name_out);
}

typedef struct mock_side {
    cnet_link  *link;
    void       *conn;
    bool        up;
    bool        down;
    cnet_status down_reason;
    uint8_t     rx[4096];
    size_t      rx_len;
    size_t      rx_busy_left;
} mock_side;

static mock_side s_a, s_b;

static mock_side *side_for(cnet_link *l)
{
    return (l == s_a.link) ? &s_a : &s_b;
}

static cnet_status mock_link_register(cnet_ctx *ctx, const cnet_link_ops *ops, void *user, cnet_link **out)
{
    (void)ops;
    (void)user;
    *out = (cnet_link *)ctx;
    return CNET_OK;
}

static cnet_status mock_conn_up(cnet_link *l, void *conn, bool initiator, const cnet_addr *remote)
{
    (void)initiator;
    (void)remote;
    mock_side *s = side_for(l);
    s->conn = conn;
    s->up = true;
    return CNET_OK;
}

static cnet_status mock_rx(cnet_link *l, void *conn, const uint8_t *data, size_t n)
{
    (void)conn;
    mock_side *s = side_for(l);
    if (s->rx_busy_left > 0u) {
        s->rx_busy_left--;
        return CNET_E_BUSY;
    }
    if (s->rx_len + n > sizeof(s->rx)) {
        return CNET_E_OVERFLOW;
    }
    memcpy(s->rx + s->rx_len, data, n);
    s->rx_len += n;
    return CNET_OK;
}

static void mock_conn_down(cnet_link *l, void *conn, cnet_status reason)
{
    (void)conn;
    mock_side *s = side_for(l);
    s->down = true;
    s->down_reason = reason;
}

static void test_sim_link_chunks_and_busy(void)
{
    memset(&s_a, 0, sizeof(s_a));
    memset(&s_b, 0, sizeof(s_b));

    cnet_host host = {0};
    host.struct_size = sizeof(host);
    host.abi = CNET_ABI_VERSION;
    host.link_register = mock_link_register;
    host.link_conn_up = mock_conn_up;
    host.link_rx = mock_rx;
    host.link_conn_down = mock_conn_down;

    sim_link_pair pair;
    sim_link_pair_init(&pair);

    cnet_link *la = (cnet_link *)(uintptr_t)0x1;
    cnet_link *lb = (cnet_link *)(uintptr_t)0x2;
    s_a.link = la;
    s_b.link = lb;

    TEST_ASSERT_EQUAL_INT(CNET_OK, sim_link_register(&pair.a, (cnet_ctx *)la, &host));
    TEST_ASSERT_EQUAL_INT(CNET_OK, sim_link_register(&pair.b, (cnet_ctx *)lb, &host));
    TEST_ASSERT_EQUAL_INT(CNET_OK, sim_link_get_ops()->open(pair.a.link, &pair.a));
    TEST_ASSERT_EQUAL_INT(CNET_OK, sim_link_get_ops()->open(pair.b.link, &pair.b));

    TEST_ASSERT_EQUAL_INT(CNET_OK, sim_link_get_ops()->connect(pair.a.link, &pair.a, NULL));
    TEST_ASSERT_TRUE(s_a.up);
    TEST_ASSERT_TRUE(s_b.up);

    uint8_t msg[300];
    for (size_t i = 0; i < sizeof(msg); i++) {
        msg[i] = (uint8_t)(i * 3u + 1u);
    }

    /* tx_busy = 2 -> first 2 sends return CNET_E_BUSY, 3rd succeeds */
    sim_link_set_tx_busy(&pair.a, 2u);
    TEST_ASSERT_EQUAL_INT(CNET_E_BUSY, sim_link_get_ops()->send(s_a.conn, msg, sizeof(msg)));
    TEST_ASSERT_EQUAL_INT(CNET_E_BUSY, sim_link_get_ops()->send(s_a.conn, msg, sizeof(msg)));
    TEST_ASSERT_EQUAL_INT(CNET_OK, sim_link_get_ops()->send(s_a.conn, msg, sizeof(msg)));

    /* Deliver in chunks of 1, 7, then 4096; with rx backpressure */
    sim_link_set_chunk_size(&pair, 1u);
    s_b.rx_busy_left = 1u;
    TEST_ASSERT_EQUAL_size_t(0u, sim_link_pump(&pair));
    TEST_ASSERT_EQUAL_size_t(0u, s_b.rx_len);

    TEST_ASSERT_EQUAL_size_t(1u, sim_link_pump(&pair));
    TEST_ASSERT_EQUAL_size_t(1u, s_b.rx_len);

    sim_link_set_chunk_size(&pair, 7u);
    TEST_ASSERT_EQUAL_size_t(1u, sim_link_pump(&pair));
    TEST_ASSERT_EQUAL_size_t(8u, s_b.rx_len);

    sim_link_set_chunk_size(&pair, 4096u);
    TEST_ASSERT_EQUAL_size_t(1u, sim_link_pump(&pair));
    TEST_ASSERT_EQUAL_size_t(sizeof(msg), s_b.rx_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(msg, s_b.rx, sizeof(msg));

    /* Drop connection notifies both */
    sim_link_drop(&pair.a, CNET_E_PEERLOST);
    TEST_ASSERT_TRUE(s_a.down);
    TEST_ASSERT_TRUE(s_b.down);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_sim_pal_determinism);
    RUN_TEST(test_sim_link_chunks_and_busy);
    return UNITY_END();
}
