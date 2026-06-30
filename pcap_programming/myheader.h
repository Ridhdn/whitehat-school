#ifndef MYHEADER_H
#define MYHEADER_H

#define ETHER_ADDR_LEN 6
#define IP_ADDR_LEN 4

// TCP 플래그 비트 마스크 
#define TH_FIN  0x01
#define TH_SYN  0x02
#define TH_RST  0x04
#define TH_PSH  0x08
#define TH_ACK  0x10
#define TH_URG  0x20

typedef struct {
    unsigned char  dest_MAC[ETHER_ADDR_LEN];  // 목적지 MAC 주소 (6바이트)
    unsigned char  src_MAC[ETHER_ADDR_LEN];   // 출발지 MAC 주소 (6바이트)
    unsigned short type;                      // 상위 계층 프로토콜 타입 (예: 0x0800 = IPv4)
} ethernet_header;

typedef struct {
    unsigned char  ip_header_len:4;  // 헤더 길이 (4비트)
    unsigned char  ip_version:4;     // IP 버전 (4비트)
    unsigned char  ip_tos;           // Type of service
    unsigned short ip_total_length;  // 전체 패킷 길이
    unsigned short ip_id;            // 식별자
    unsigned short ip_frag_offset;   // 플래그 + 단편화 오프셋
    unsigned char  ip_ttl;           // Time to live
    unsigned char  ip_protocol;      // 상위 프로토콜 (TCP=6, UDP=17)
    unsigned short ip_checksum;      // 체크섬
    struct in_addr ip_srcaddr;       // 출발지 IP
    struct in_addr ip_dstaddr;       // 목적지 IP
} ip_header;

typedef struct {
    unsigned short src_port;      // 출발지 포트
    unsigned short dest_port;     // 목적지 포트
    unsigned int   seq_num;       // 시퀀스 번호
    unsigned int   ack_num;       // 확인응답 번호
    unsigned char  reserved:4;    // 예약 영역 (4비트)
    unsigned char  data_offset:4; // 헤더 길이 (4비트, 4바이트 단위)
    unsigned char  flags;         // 플래그 (SYN, ACK, FIN, RST 등)
    unsigned short window_size;   // 윈도우 크기
    unsigned short checksum;      // 체크섬
    unsigned short urgent_ptr;    // urgent pointer
}tcp_header;

#endif