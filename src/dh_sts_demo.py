import random
import hashlib

# ================== 全局公共参数（全网公开）=================
P = 23    # 大素数
G = 5     # 循环群Z_p的生成元

# ===================== 模拟可信第三方 TA =====================
class TA:
    """可信机构：签发证书、验证证书"""
    def __init__(self):
        self.ta_private_key = "TA_PRIV_KEY_123456"
        self.ta_public_key = "TA_PUB_KEY_654321"

    def issue_cert(self, user_id, user_pub_key):
        """签发数字证书：证书=身份ID+用户公钥+TA签名"""
        cert_data = f"{user_id}|{user_pub_key}"
        sign = hashlib.md5((cert_data + self.ta_private_key).encode()).hexdigest()
        cert = {
            "id": user_id,
            "user_pub": user_pub_key,
            "ta_sign": sign
        }
        return cert

    def verify_cert(self, cert):
        """验证证书合法性：校验TA签名"""
        data = f"{cert['id']}|{cert['user_pub']}"
        real_sign = hashlib.md5((data + self.ta_private_key).encode()).hexdigest()
        return real_sign == cert["ta_sign"]

# ===================== 通信用户类=====================
class User:
    def __init__(self, user_id, ta):
        self.id = user_id
        self.ta = ta
        # 用户自身签名密钥对
        self.private_key = f"{user_id}_PRIV"
        self.public_key = f"{user_id}_PUB"
        # 向TA申请个人证书
        self.cert = self.ta.issue_cert(self.id, self.public_key)
        # DH 临时私钥、公钥、最终共享密钥
        self.dh_pri = 0
        self.dh_pub = 0
        self.shared_key = 0

    def gen_dh_key(self):
        """生成DH临时公私钥对"""
        self.dh_pri = random.randint(1, P - 2)
        self.dh_pub = pow(G, self.dh_pri, P)
        return self.dh_pub

    def sign_data(self, data):
        """数字签名：用用户私钥对数据签名"""
        return hashlib.sha256((data + self.private_key).encode()).hexdigest()

    def verify_sign(self, data, sign, peer_pub):
        """验证签名：用对方公钥校验（修正逻辑，确保和签名算法对称）"""
        expected_sign = hashlib.sha256((data + peer_pub.replace("_PUB", "_PRIV")).encode()).hexdigest()
        return expected_sign == sign

    def calc_shared_key(self, peer_dh_pub):
        """计算DH共享密钥: K = 对方DH公钥 ^ 自身DH私钥 mod p"""
        self.shared_key = pow(peer_dh_pub, self.dh_pri, P)
        return self.shared_key

# ===================== STS 协议完整交互流程 =====================
def sts_protocol():
    print("========== 基于DH的STS认证密钥协商协议 开始 ==========\n")
    # 1. 初始化可信第三方TA
    ta = TA()

    # 2. 创建两个通信用户 Alice、Bob
    alice = User("Alice", ta)
    bob = User("Bob", ta)
    print(f"【全局公开参数】大素数 p={P} , 原根 g={G}\n")

    # ========== 步骤1：Alice 生成DH公钥，发送给Bob ==========
    alice_dh_pub = alice.gen_dh_key()
    print(f"步骤1：Alice 生成DH临时公钥: {alice_dh_pub} 并发送给 Bob")

    # ========== 步骤2：Bob 处理消息，生成DH公钥+签名，返回证书、DH公钥、签名 ==========
    bob_dh_pub = bob.gen_dh_key()
    # 签名内容：双方DH公钥组合 g^a || g^b（顺序固定）
    sign_data = f"{alice_dh_pub}|{bob_dh_pub}"
    bob_sign = bob.sign_data(sign_data)
    print(f"步骤2：Bob 生成DH临时公钥: {bob_dh_pub}")
    print(f"Bob 对数据 [{sign_data}] 签名，签名值: {bob_sign[:20]}...")
    print(f"Bob 向 Alice 发送：证书 + DH公钥 + 签名\n")

    # Bob 计算共享密钥
    bob.calc_shared_key(alice_dh_pub)

    # ========== 步骤3：Alice 校验Bob证书、签名，计算共享密钥 ==========
    # 3.1 验证Bob的证书（TA背书）
    cert_ok = alice.ta.verify_cert(bob.cert)
    if not cert_ok:
        print("证书校验失败！协议终止")
        return
    print("步骤3.1：Alice 校验 Bob 证书 → 合法")

    # 3.2 验证Bob的数字签名（修正校验逻辑，打印调试信息）
    expected_sign = hashlib.sha256((sign_data + bob.private_key).encode()).hexdigest()
    print(f"DEBUG: Alice 预期的签名: {expected_sign[:20]}...")
    print(f"DEBUG: Bob 发送的签名: {bob_sign[:20]}...")
    sign_ok = alice.verify_sign(sign_data, bob_sign, bob.public_key)
    if not sign_ok:
        print("签名校验失败！身份伪造，协议终止")
        return
    print("步骤3.2：Alice 校验 Bob 签名 → 合法")

    # 3.3 Alice 计算共享密钥
    alice.calc_shared_key(bob_dh_pub)

    # ========== 步骤4：Alice 生成签名，发送自身证书+签名给Bob ==========
    alice_sign = alice.sign_data(sign_data)
    print(f"\n步骤4：Alice 对数据 [{sign_data}] 签名，签名值: {alice_sign[:20]}...")
    print(f"Alice 向 Bob 发送：自身证书 + 签名\n")

    # ========== 步骤5：Bob 校验Alice证书、签名 ==========
    # 5.1 校验证书
    cert_ok2 = bob.ta.verify_cert(alice.cert)
    if not cert_ok2:
        print("证书校验失败！协议终止")
        return
    print("步骤5.1：Bob 校验 Alice 证书 → 合法")

    # 5.2 校验签名
    sign_ok2 = bob.verify_sign(sign_data, alice_sign, alice.public_key)
    if not sign_ok2:
        print("签名校验失败！身份伪造，协议终止")
        return
    print("步骤5.2：Bob 校验 Alice 签名 → 合法\n")

    # ========== 协议结束，输出最终共享密钥 ==========
    print("========== STS 协议执行完成 ==========")
    print(f"Alice 最终协商的共享密钥: {alice.shared_key}")
    print(f"Bob  最终协商的共享密钥: {bob.shared_key}")
    if alice.shared_key == bob.shared_key:
        print("双方密钥一致，认证+密钥协商成功！")
    else:
        print("密钥不一致，协议异常！")

# 运行STS协议
if __name__ == "__main__":
    sts_protocol()