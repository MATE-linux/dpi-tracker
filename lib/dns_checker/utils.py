import dns.message
import dns.asyncquery
import dns.rdatatype
import logging

logger = logging.getLogger("dpi_tracker.dns_checker.utils")

async def verify_resolver_identity(resolver_ip: str, port: int = 53, timeout: float = 2.0) -> dict:
    """
    Проверяет подлинность DNS-резолвера с помощью whoami-запросов.
    Возвращает словарь с результатами проверки.
    """
    result = {
        "ip": resolver_ip,
        "is_genuine": False,
        "detected_as": "unknown",
        "error": None
    }

    # Используем whoami.akamai.net, так как он возвращает чистую A-запись (проще парсить, чем TXT)
    query = dns.message.make_query('whoami.akamai.net', 'A')

    try:
        response = await dns.asyncquery.udp(query, resolver_ip, port=port, timeout=timeout)

        detected_ips = [
            item.address for record in response.answer
            if record.rdtype == dns.rdatatype.A
            for item in record
        ]

        if detected_ips:
            detected_ip = detected_ips[0]
            result["detected_as"] = detected_ip

            # Если возвращенный IP совпадает с тем, к которому мы обращались
            if detected_ip == resolver_ip:
                result["is_genuine"] = True
            else:
                result["error"] = f"Transparent proxy detected! Expected {resolver_ip}, but resolver identified as {detected_ip}"
        else:
            result["error"] = "Empty response (possible NXDOMAIN or spoofing)"

    except dns.exception.Timeout:
        result["error"] = "Timeout (Resolver dropped the whoami query)"
    except Exception as e:
        result["error"] = str(e)

    return result
