import random
import hashlib
import socket
import threading
from Crypto.Cipher import DES
from Crypto.Random import get_random_bytes

# ===================== 全局DH公开参数 =====================
P = 23
G = 5

# ===================== 模拟可信第三方TA =====================
class TA:
    def __init__(self):
        self.ta_pri = "TA_PRIV_000000"

    def verify_cert(self, uid, pub_key, ta_sign):
        cert_data = f"{uid}|{pub_key}"
        expected_sign = hashlib.md5((cert_data + self.ta_pri).encode()).hexdigest()
        return expected_sign == ta_sign

# ===================== STS/DH 用户类 =====================
class STSUser:
    def __init__(self, uid, ta):
        self.uid = uid
        self.ta = ta
        self.pri_key = f"{uid}_PRIV"
        self.pub_key = f"{uid}_PUB"
        # 生成证书
        cert_data = f"{uid}|{self.pub_key}"
        self.ta_sign = hashlib.md5((cert_data + self.ta.ta_pri).encode()).hexdigest()
        self.dh_pri = 0
        self.dh_pub = 0
        self.dh_shared_key = 0

    def gen_dh(self):
        self.dh_pri = random.randint(1, P - 2)
        self.dh_pub = pow(G, self.dh_pri, P)
        return self.dh_pub

    def calc_shared(self, peer_dh_pub):
        self.dh_shared_key = pow(peer_dh_pub, self.dh_pri, P)
        return self.dh_shared_key

    def sign(self, data):
        """数字签名：用自身私钥签名"""
        return hashlib.sha256((data + self.pri_key).encode()).hexdigest()

    def verify_sign(self, data, sign, peer_pub):
        """验证对方签名：用对方公钥推导其私钥，验证签名"""
        peer_pri = peer_pub.replace("_PUB", "_PRIV")
        expected_sign = hashlib.sha256((data + peer_pri).encode()).hexdigest()
        return expected_sign == sign

# ===================== DES-OFB 加解密工具 =====================
class DES_OFB:
    @staticmethod
    def pkcs7_pad(data: bytes, block_size: int = 8) -> bytes:
        pad_len = block_size - len(data) % block_size
        return data + bytes([pad_len] * pad_len)

    @staticmethod
    def pkcs7_unpad(data: bytes) -> bytes:
        pad_len = data[-1]
        return data[:-pad_len]

    @staticmethod
    def encrypt(plain_text: str, key: bytes) -> bytes:
        iv = get_random_bytes(8)
        cipher = DES.new(key, DES.MODE_OFB, iv)
        padded = DES_OFB.pkcs7_pad(plain_text.encode("utf-8"))
        cipher_text = cipher.encrypt(padded)
        return iv + cipher_text

    @staticmethod
    def decrypt(cipher_data: bytes, key: bytes) -> str:
        iv = cipher_data[:8]
        cipher_text = cipher_data[8:]
        cipher = DES.new(key, DES.MODE_OFB, iv)
        plain_padded = cipher.decrypt(cipher_text)
        plain_bytes = DES_OFB.pkcs7_unpad(plain_padded)
        return plain_bytes.decode("utf-8")

# ===================== STS 协议交互 =====================
def run_sts(sock, self_user, is_server):
    ta = self_user.ta

    if is_server:
        # 服务端流程：接收Alice DH公钥 → 发送Bob DH公钥+证书+签名 → 接收Alice签名
        alice_dh = int(sock.recv(1024).decode())
        bob = self_user
        bob_dh = bob.gen_dh()
        sign_data = f"{alice_dh}|{bob_dh}"
        bob_sign = bob.sign(sign_data)
        # 发送：bob_dh, bob_pub, bob_ta_sign, bob_sign
        send_buf = f"{bob_dh}|{bob.pub_key}|{bob.ta_sign}|{bob_sign}"
        sock.send(send_buf.encode())
        # 计算共享密钥
        bob.calc_shared(alice_dh)
        # 接收Alice的签名和公钥
        recv_buf = sock.recv(1024).decode().split("|")
        alice_sign = recv_buf[0]
        alice_pub = recv_buf[1]
        # 验证Alice签名
        if not bob.verify_sign(sign_data, alice_sign, alice_pub):
            print("【STS】Alice签名校验失败，认证终止！")
            return None
        print("【STS】双方身份认证通过")
        return bob.dh_shared_key
    else:
        # 客户端流程：发送Alice DH公钥 → 接收Bob DH公钥+证书+签名 → 发送Alice签名+公钥
        alice = self_user
        alice_dh = alice.gen_dh()
        sock.send(str(alice_dh).encode())
        # 接收Bob的数据
        recv_buf = sock.recv(1024).decode().split("|")
        bob_dh = int(recv_buf[0])
        bob_pub = recv_buf[1]
        bob_ta_sign = recv_buf[2]
        bob_sign = recv_buf[3]
        sign_data = f"{alice_dh}|{bob_dh}"
        # 验证Bob证书
        if not ta.verify_cert("Bob", bob_pub, bob_ta_sign):
            print("【STS】Bob证书非法，认证终止！")
            return None
        # 验证Bob签名
        if not alice.verify_sign(sign_data, bob_sign, bob_pub):
            print("【STS】Bob签名校验失败，认证终止！")
            return None
        # 计算共享密钥
        alice.calc_shared(bob_dh)
        # 发送Alice签名+公钥
        alice_sign = alice.sign(sign_data)
        send_buf = f"{alice_sign}|{alice.pub_key}"
        sock.send(send_buf.encode())
        print("【STS】双方身份认证通过")
        return alice.dh_shared_key

# ===================== 加密通信通用收发线程 =====================
def recv_encrypted(sock, des_key):
    while True:
        try:
            data = sock.recv(2048)
            if not data:
                print("连接断开")
                break
            msg = DES_OFB.decrypt(data, des_key)
            print(f"\n[对方消息]：{msg}")
        except Exception as e:
            print("接收异常：", e)
            break

def send_encrypted(sock, des_key):
    while True:
        msg = input("[请输入消息]：")
        enc_data = DES_OFB.encrypt(msg, des_key)
        sock.send(enc_data)

# ===================== 加密通信 服务端 =====================
def encrypted_server():
    HOST = "0.0.0.0"
    PORT = 8888
    ta = TA()
    self_user = STSUser("Bob", ta)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(1)
    print(f"加密通信服务端启动，端口 {PORT}，等待连接...")

    conn, addr = server.accept()
    print(f"已接入客户端：{addr}")

    dh_key = run_sts(conn, self_user, is_server=True)
    if dh_key is None:
        conn.close()
        server.close()
        return

    # DH密钥 → SHA256 → DES密钥（取前8字节）
    hash_obj = hashlib.sha256(str(dh_key).encode())
    des_key = hash_obj.digest()[:8]
    print(f"【密钥衍生】DH共享密钥：{dh_key} → 生成DES密钥成功")

    t_recv = threading.Thread(target=recv_encrypted, args=(conn, des_key))
    t_recv.daemon = True
    t_recv.start()
    send_encrypted(conn, des_key)

    conn.close()
    server.close()

# ===================== 加密通信 客户端 =====================
def encrypted_client():
    SERVER_IP = "127.0.0.1"
    PORT = 8888
    ta = TA()
    self_user = STSUser("Alice", ta)

    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect((SERVER_IP, PORT))
    print("已连接加密服务端，开始身份认证与密钥协商...")

    dh_key = run_sts(client, self_user, is_server=False)
    if dh_key is None:
        client.close()
        return

    hash_obj = hashlib.sha256(str(dh_key).encode())
    des_key = hash_obj.digest()[:8]
    print(f"【密钥衍生】DH共享密钥：{dh_key} → 生成DES密钥成功")

    t_recv = threading.Thread(target=recv_encrypted, args=(client, des_key))
    t_recv.daemon = True
    t_recv.start()
    send_encrypted(client, des_key)

    client.close()

# ===================== 入口选择 =====================
if __name__ == "__main__":
    print("===== 加密点对点通信程序 =====")
    print("1. 启动服务端")
    print("2. 启动客户端")
    choice = input("请选择(1/2)：")
    if choice == "1":
        encrypted_server()
    elif choice == "2":
        encrypted_client()
    else:
        print("输入错误")