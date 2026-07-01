# ============================================================================
# Paper:   Protocol Prying: Systematic Vulnerability Research in the Apple
#          AirDrop and Android Quick Share Proximity Transfer Protocols
# Venue:   WOOT'26 (20th USENIX WOOT Conference on Offensive Technologies)
# Authors: Arash Ale Ebrahim, Nils Ole Tippenhauer
# ============================================================================
from .encoder import encode_input, encode_plist, build_cpio, dvzip_compress
from .decoder import FuzzResponse, Outcome, parse_http_response
from .xpc_encoder import encode_xpc_input, encode_xpc_sequence

__all__ = [
    "encode_input", "encode_plist", "build_cpio", "dvzip_compress",
    "FuzzResponse", "Outcome", "parse_http_response",
    "encode_xpc_input", "encode_xpc_sequence",
]
