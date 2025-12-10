#Libraries Used:
#- Python 3.x
#- random (built-in)
#- math (built-in)
#- csv (built-in)
#- collections.Counter (built-in)
#- statistics (built-in)
#- python-pptx (optional for PPT generation)
import random
import math
import csv
from collections import Counter
import statistics

def shannon_entropy(counts):
    total = sum(counts)
    if total == 0:
        return 0.0
    ent = 0.0
    for c in counts:
        p = c/total
        if p>0:
            ent -= p * math.log2(p)
    return ent

def generate_ip(idx):
    
    return f"10.{(idx>>16)&255}.{(idx>>8)&255}.{idx&255}"

def simulate_traffic(num_windows=200, avg_packets_per_window=1000, baseline_unique_sources=200, attack_windows=None, attack_type='concentrated'):
    """
    Simulate traffic across time windows.
    attack_windows: list of window indices to inject attacks
    attack_type: 'concentrated' or 'distributed'
    """
    traffic = [] 
    labels = []   

    
    sources = [generate_ip(i+1) for i in range(baseline_unique_sources)]
   
    weights = [1.0/(i+1) for i in range(len(sources))]
    s = sum(weights)
    weights = [w/s for w in weights]

    attacker_ips = [generate_ip(1000+i) for i in range(500)] 

    for w in range(num_windows):
        n_packets = max(1, int(random.gauss(avg_packets_per_window, avg_packets_per_window*0.1)))
        window_packets = []
        
        for _ in range(n_packets):
            src = random.choices(sources, weights)[0]
            window_packets.append(src)
        is_attack = 0
        if attack_windows and w in attack_windows:
            is_attack = 1
            
            if attack_type == 'concentrated':
               
                chosen = random.sample(attacker_ips, k=3)
                for _ in range(int(n_packets*1.5)):  # extra flood
                    window_packets.append(random.choice(chosen))
            elif attack_type == 'distributed':
                
                chosen = random.sample(attacker_ips, k=200)
                for _ in range(int(n_packets*1.5)):
                    window_packets.append(random.choice(chosen))
            else:
                
                chosen = random.sample(attacker_ips, k=3)
                for _ in range(int(n_packets*1.5)):
                    window_packets.append(random.choice(chosen))

        traffic.append(window_packets)
        labels.append(is_attack)
    return traffic, labels

def compute_entropy_per_window(traffic):
    entropies = []
    for window in traffic:
        cnt = Counter(window)
        ent = shannon_entropy(list(cnt.values()))
        entropies.append(ent)
    return entropies

def detect_attacks_by_entropy(entropies, baseline_windows=50, z_threshold=2.5):
    baseline = entropies[:baseline_windows]
    mu = statistics.mean(baseline)
    sigma = statistics.pstdev(baseline) if statistics.pstdev(baseline)>0 else 1e-6
    detections = []
    z_scores = []
    for e in entropies:
        z = (e - mu)/sigma
        z_scores.append(z)
        if abs(z) > z_threshold:
            detections.append(1)
        else:
            detections.append(0)
    return detections, z_scores, mu, sigma

def evaluate(labels, detections):
    tp = sum(1 for l,d in zip(labels,detections) if l==1 and d==1)
    tn = sum(1 for l,d in zip(labels,detections) if l==0 and d==0)
    fp = sum(1 for l,d in zip(labels,detections) if l==0 and d==1)
    fn = sum(1 for l,d in zip(labels,detections) if l==1 and d==0)
    accuracy = (tp+tn)/len(labels)
    precision = tp/(tp+fp) if (tp+fp)>0 else 0.0
    recall = tp/(tp+fn) if (tp+fn)>0 else 0.0
    f1 = 2*precision*recall/(precision+recall) if (precision+recall)>0 else 0.0
    return {'tp':tp,'tn':tn,'fp':fp,'fn':fn,'accuracy':accuracy,'precision':precision,'recall':recall,'f1':f1}

def save_results(entropies, z_scores, labels, detections, out_csv='entropy_results.csv'):
    with open(out_csv,'w',newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['window','entropy','z_score','label','detection'])
            for i,(e,z,l,d) in enumerate(zip(entropies,z_scores,labels,detections)):
                writer.writerow([i,e,z,l,d])

if __name__ == "__main__":
    random.seed(42)

   
    attack_windows = list(range(80,100)) + list(range(150,170))
    traffic, labels = simulate_traffic(num_windows=200, avg_packets_per_window=1200, baseline_unique_sources=300, attack_windows=attack_windows, attack_type='concentrated')

    entropies = compute_entropy_per_window(traffic)
    detections, z_scores, mu, sigma = detect_attacks_by_entropy(entropies, baseline_windows=50, z_threshold=2.5)

    metrics = evaluate(labels, detections)
    print("Baseline mean entropy (first 50 windows):", mu)
    print("Baseline stddev entropy:", sigma)
    print("Detection metrics:")
    for k,v in metrics.items():
        print(f"  {k}: {v}")

    save_results(entropies, z_scores, labels, detections, out_csv='entropy_results.csv')
    print("Saved window-level results to entropy_results.csv")
