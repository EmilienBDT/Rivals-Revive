//! `DirtySDK` `QoS` coordinator: HTTP XML endpoints (`/qos/qos`, `/qos/firewall`,
//! `/qos/firetype`) and UDP probe responder (`30`-byte latency + bandwidth probes).

pub mod udp;
pub mod xml;

pub use udp::{
    LATENCY_PROBE_LEN, LATENCY_REPLY_LEN, LATENCY_REPLY_REQUEST_ID, MIN_PROBE_LEN, QosProbeKind,
    build_qos_probe_reply, reply_qos_udp_once,
};
pub use xml::{
    DEFAULT_QOS_FIRETYPE, DEFAULT_QOS_INTERFACES, DEFAULT_QOS_NUM_PROBES, DEFAULT_QOS_PROBE_SIZE,
    DEFAULT_QOS_REQ_SECRET, DEFAULT_QOS_REQUEST_ID, DEFAULT_QOS_UPSTREAM_BPS,
    MAX_QOS_HTTP_HEAD_BYTES, QosConfig, QosEndpoint, build_qos_http_response, build_qos_xml_body,
    parse_http_request_target, parse_qos_endpoint, serve_qos_http_stream,
};
