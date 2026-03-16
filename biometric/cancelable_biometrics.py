import hashlib
import secrets
import numpy as np

from config import EMBEDDING_DIM, PROJECTION_DIM, ALPHA


class CancelableBiometrics:

    def __init__(self, user_id):

        self.user_id = user_id
        self.token, self.salt = self.generate_token()
        self.R = self.generate_projection_matrix()

    # 3.4.1 TOKEN GENERATION
    def generate_token(self):

        salt = secrets.token_bytes(16)

        token = hashlib.sha256(
            self.user_id.encode() + salt
        ).digest()

        return token, salt

    # 3.4.2 RANDOM PROJECTION
    def generate_projection_matrix(self):

        seed = int.from_bytes(self.token[:8], "big")

        rng = np.random.default_rng(seed)

        R = rng.normal(
            0, 1, (PROJECTION_DIM, EMBEDDING_DIM)
        )

        return R

    # 3.4.3 NONLINEAR HARDENING
    def nonlinear_transform(self, y):

        return np.tanh(ALPHA * y)

    # 3.4.4 QUANTIZATION
    def quantize(self, z):

        return (z > 0).astype(np.uint8)

    # FULL TRANSFORMATION PIPELINE
    def transform(self, embedding):

        y = np.dot(self.R, embedding)

        z = self.nonlinear_transform(y)

        template = self.quantize(z)

        return template

    # HAMMING DISTANCE
    def hamming_distance(self, a, b):

        return int(np.sum(a != b))
