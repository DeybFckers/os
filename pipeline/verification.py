import cv2
import torch
import numpy as np
import statistics

from facenet_pytorch import InceptionResnetV1

from crypto.aes_crypto import decrypt_template
from utils.metrics import start_timer, end_timer
from config import TRIAL_RUNS, HAMMING_THRESHOLD


model = InceptionResnetV1(pretrained='vggface2').eval()


def capture_face():

    cap = cv2.VideoCapture(0)

    print("Press SPACE to verify")

    while True:

        ret, frame = cap.read()

        cv2.imshow("Verification", frame)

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


def _run_verification_once(face, stored):
    """
    Single verification pass.
    Returns (accepted, dist) and zeroes the raw probe embedding.
    """
    embedding = extract_embedding(face)

    cb = stored["cb"]

    probe_template = cb.transform(embedding)

    # Overwrite raw embedding immediately after transformation (paper §IV-C)
    embedding[:] = 0.0

    stored_template = decrypt_template(
        stored["key"],
        stored["nonce"],
        stored["ciphertext"]
    )

    dist = cb.hamming_distance(probe_template, stored_template)

    accepted = dist <= HAMMING_THRESHOLD

    return accepted, dist


def verify(user_id, stored):

    face = capture_face()

    # --- Averaged latency measurement (paper §IV-D, §VI) ---
    latencies = []

    t0 = start_timer()
    accepted, dist = _run_verification_once(face, stored)
    latencies.append(end_timer(t0))

    for _ in range(TRIAL_RUNS - 1):
        t0 = start_timer()
        _run_verification_once(face, stored)
        latencies.append(end_timer(t0))

    mean_latency = statistics.mean(latencies)
    stdev_latency = statistics.stdev(latencies) if len(latencies) > 1 else 0.0

    return accepted, dist, mean_latency, stdev_latency, latencies
