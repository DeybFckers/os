import cv2
import torch
import numpy as np

from facenet_pytorch import InceptionResnetV1

from biometric.cancelable_biometrics import CancelableBiometrics
from crypto.aes_crypto import encrypt_template
from utils.metrics import start_timer, end_timer
from config import TRIAL_RUNS


model = InceptionResnetV1(pretrained='vggface2').eval()


def capture_face():

    cap = cv2.VideoCapture(0)

    print("Press SPACE to capture face")

    while True:

        ret, frame = cap.read()

        cv2.imshow("Enrollment Camera", frame)

        if cv2.waitKey(1) & 0xFF == 32:
            break

    cap.release()
    cv2.destroyAllWindows()

    return frame


def extract_embedding(image):

    img = cv2.resize(image, (160, 160))

    img = img.transpose(2, 0, 1)

    img = torch.tensor(img).float().unsqueeze(0)

    embedding = model(img).detach().numpy()[0]

    return embedding


def _run_enrollment_once(name, face):
    """
    Single enrollment pass.
    Returns (key, nonce, ciphertext, cb) and zeroes the raw embedding.
    """
    embedding = extract_embedding(face)

    cb = CancelableBiometrics(name)

    template = cb.transform(embedding)

    # Overwrite raw embedding immediately after transformation (paper §IV-C)
    embedding[:] = 0.0

    key, nonce, ciphertext = encrypt_template(template)

    return key, nonce, ciphertext, cb


def enroll():

    print("\nEnter your name for enrollment:")

    name = input("Name: ")

    face = capture_face()

    # --- Averaged latency measurement (paper §IV-D, §VI) ---
    # First run is also the one whose artifacts (key, template) are kept.
    latencies = []

    t0 = start_timer()
    key, nonce, ciphertext, cb = _run_enrollment_once(name, face)
    latencies.append(end_timer(t0))

    # Remaining TRIAL_RUNS - 1 warmup/repeat runs for the latency average.
    # These reuse the already-captured face frame (no repeated camera captures).
    for _ in range(TRIAL_RUNS - 1):
        t0 = start_timer()
        _run_enrollment_once(name, face)
        latencies.append(end_timer(t0))

    import statistics
    mean_latency = statistics.mean(latencies)
    stdev_latency = statistics.stdev(latencies) if len(latencies) > 1 else 0.0

    return {
        "name": name,
        "key": key,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "cb": cb,
        "latency": mean_latency,
        "latency_stdev": stdev_latency,
        "latency_samples": latencies,
    }
