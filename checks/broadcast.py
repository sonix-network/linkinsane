from scapy.all import *
import threading
import time

from . import lib


class BroadcastCheck(lib.Check):
    burst_size = 100

    def __init__(self, logger):
        self.seen_full_burst = False
        self.counter = 2 * self.burst_size
        self.logger = logger
        self.replay_counts = [None, None]
        self.second_replay = None

    def run(self, iface):
        packet = (
            Ether(
                dst='ff:ff:ff:ff:ff:ff',
                src=get_if_hwaddr(iface)
            ) /
            IP(dst='255.255.255.255') /
            UDP(dport=12345) /
            Raw(load='x' * 1000)
        )
        self.replay_burst(0, iface, packet)
        self.second_replay = threading.Thread(target=self.send_second, args=(iface, packet))
        self.second_replay.start()
        self.end_time = time.time() + 2.0

    def replay_burst(self, index, iface, packet):
        try:
            result = sendpfast([packet] * self.burst_size, iface=iface, parse_results=True)
        except (OSError, RuntimeError, ValueError) as exc:
            self.logger.warning("Broadcast replay %d failed: %s", index + 1, exc)
            return

        if not isinstance(result, dict):
            return
        if result.get("failed") == 0 and result.get("truncated") == 0:
            transmitted = result.get("successful")
            if type(transmitted) is int and result.get("packets") == transmitted:
                self.replay_counts[index] = transmitted

    def send_second(self, iface, packet):
        time.sleep(1)
        self.replay_burst(1, iface, packet)

    def receive(self, source, pkt):
        if source == 'remote' and UDP in pkt:
            udp = pkt[UDP]
            if udp.dport == 12345:
                self.counter -= 1
                self.logger.debug('Missing %d packets from burst', self.counter)
                self.seen_full_burst = self.counter <= 0
        if self.seen_full_burst:
            return self.RECEIVE_DONE
        return self.RECEIVE_AGAIN if time.time() < self.end_time else self.RECEIVE_DONE

    def result(self):
        if self.second_replay is not None:
            self.second_replay.join()

        if self.replay_counts != [self.burst_size, self.burst_size]:
            status = lib.WARNING
        else:
            status = lib.FAILED if self.seen_full_burst else lib.PASSED

        first, second = [str(count) if count is not None else "unverified" for count in self.replay_counts]
        details = f"TX reports {first}/{self.burst_size}, {second}/{self.burst_size}; receiver missing {max(0, self.counter)}"
        return [('Broadcast burst should be supressed', status, details)]


lib.register_check(BroadcastCheck)
