from Security.models.group_models.group_state import GroupState
from Security.models.key_models.protocols.application_message import ApplicationMessage
from Security.services.message_services.evil_message_service import MessageService


# Attacker class that poses as a network sniffer collecting the encrypted messages for later use
# Mallory steals the state of a user which contains the neeeded information to decrypt messages.
class MallorySniff:
    def __init__(self) -> None:
        self.loggedTraffic: list[ApplicationMessage] = []
        
    def attackerDecrypt(self, service: MessageService, stolen_state: GroupState) -> None:
        attacker_state = stolen_state
        for packet in self.loggedTraffic:
            try:
                plaintext = service.decrypt(attacker_state, packet)
                print(f"[MALLORY] decrypted successfully: {plaintext}")
            except Exception as err:
                print(f"[MALLORY] Failed on Message: {err}")
