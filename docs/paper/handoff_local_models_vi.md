# Bàn giao: chạy mô hình local trên ba track (OWASP, ứng dụng thực, AI)

## 1. Hiện trạng

| Phần | Trạng thái |
| --- | --- |
| OWASP, mô hình đóng băng (DeepSeek trên Vertex), 809 alert, 15 cell | **Đang dừng.** 6/15 cell xong (full context: enforced và prompt-only, 3 lần lặp). Cell 7 (no-requirements, full) dừng vì 94/809 run vẫn lỗi sau retry, lỗi HTTP 403 từ dịch vụ mô hình (từ khoảng 19:36 UTC ngày 01/12). 8 cell còn lại chưa chạy |
| Ứng dụng thực, 252 alert | Đã phân xử và merge nhãn (108 genuine, 144 false alarm; 1 alert undecided bị loại). Đã có manifest, bản `misleading-comment`, danh sách alert. **Chưa freeze, chưa chạy** |
| AI sinh mã, 79 alert (toàn bộ genuine) | Đã có manifest và danh sách alert. **Chưa freeze, chưa chạy** |
| Mã cho hai track mới | `b11_test_gate.py` và `b12_test_run.py` nhận `--track owasp\|realapp\|ai` |
| Mô hình local | Runner mới `scripts/exp/b13_local_run.py`. Đã chạy dry-run trên track AI và chạy thật 4 run (2 alert development, enforced và prompt-only) với Ollama `qwen2.5:3b`: luồng chạy hết, cả 4 run là Needs-More-Data, có cảnh báo output không parse được. Đây chỉ là kiểm tra kỹ thuật, không phải kết quả. **Chưa chạy smoke đủ 20 alert, chưa chạy test** |

## 2. Quy tắc để kết quả local dùng được trong paper

1. Mô hình local nằm **ngoài freeze** (plan v3.3 đóng băng một mô hình). Báo cáo là phân tích bổ sung sau freeze, bảng riêng, không gộp với DeepSeek, không gộp giữa các track.
2. Trước khi chạy trên dữ liệu test, ghi lại cho mỗi mô hình: tên và revision (hash) trọng số, quantization, phần mềm phục vụ và phiên bản, context length, phần cứng, số session song song. Danh sách mô hình chốt trước, mô hình nào đã chạy thì đều báo cáo.
3. Không sửa prompt, policy, câu hỏi, `config/*.yaml` hay mã verification. Chỉ đổi mô hình, provider, thư mục chạy, số session (runner làm đúng bốn thứ này).
4. Chỉ thử cấu hình trên dữ liệu **development** (mục 6). Không chỉnh gì sau khi đã xem kết quả test.
5. Needs-More-Data giữ nguyên là chưa quyết định, không tính là dismissal.

## 3. Ma trận chạy (giống DeepSeek)

| Phương pháp | OWASP full | OWASP hard (function-only) | Ứng dụng thực | AI |
| --- | --- | --- | --- | --- |
| Enforced | 3 lần | 3 lần | 3 lần, cả hai điều kiện | 1 lần, full |
| Prompt-only | 3 lần | 3 lần | 3 lần, cả hai điều kiện | 1 lần, full |
| No-requirements | 1 lần | 1 lần | 1 lần, cả hai điều kiện | |
| Single call | 1 lần | | 1 lần | |
| Run mỗi alert | 15 | | 15 | 2 |
| Tổng run | 12.135 | | 3.780 | 158 |

Tổng 16.073 run cho một mô hình. Ở 10 giây mỗi run, chạy tuần tự là khoảng 45 giờ; ở 30 giây là khoảng 134 giờ. Đo tốc độ ở bước smoke rồi mới quyết định. Nếu không đủ sức, ưu tiên: AI, ứng dụng thực, OWASP full, OWASP hard. Thu nhỏ ma trận phải quyết định trước khi chạy và ghi vào báo cáo.

## 4. Dữ liệu cần nhận riêng (không có trong git)

Gói dữ liệu: `vhx_local_data_2026-12-03.zip` (718 MB, khoảng 2,9 GB sau khi giải nén), SHA-256 `ae713d55285e45b7230a760d96e1a52c81d9f788019f21081e2a30364e41bebf`.

Thứ tự: **clone trước** (mục 5), **rồi giải nén zip vào thư mục cha `<gốc>`** của bản clone (`git clone` từ chối thư mục đã có file). Trên Windows chọn `<gốc>` ngắn, ví dụ `D:\vhx`: đường dẫn dài nhất trong zip là 245 ký tự. Zip chứa nhãn của alert và mã nguồn bên thứ ba (kèm keystore, private key mẫu của chính các ứng dụng đó): không đưa lên repository công khai.

Bố cục thư mục: repository và `exp-data` là hai thư mục cạnh nhau.

```
<gốc>/VulnHunterX/            # clone, checkout exp/day13-tracks
  repos/java/<copy>/          # mã nguồn các bản copy
  output/java/<copy>/context/ # context tree-sitter
<gốc>/exp-data/work/
  shopapp-java/  manifest.jsonl, manifest_mc.jsonl, name_map.json (+ .sha256)
  test/          owasp_sample.jsonl (+ .sha256)
  test_realapp/  manifest.jsonl, manifest_mc.jsonl, sample.jsonl (+ .sha256)
  test_ai/       sample.jsonl (+ .sha256)
  b7/            ai_manifest.jsonl (+ .sha256)
  dev/           dev_manifest.jsonl, dev_manifest_mc.jsonl (+ .sha256)
  smoke/         smoke_ids.txt (+ .sha256)
```

| Track | Bản copy trong `repos/java` và `output/java` |
| --- | --- |
| OWASP | `shopapp-java`, `shopapp-java-mc` |
| Ứng dụng thực | các `app-*`, `oss-*` có trong manifest và bản `-mc` tương ứng (20 + 20) |
| AI | các `gen-*` có trong `ai_manifest.jsonl` |
| Development (smoke) | các copy có trong `dev_manifest*.jsonl` |

SHA-256 để đối chiếu sau khi nhận (8 ký tự đầu):

| File | SHA-256 |
| --- | --- |
| `shopapp-java/manifest.jsonl` | `88ea0d48` |
| `shopapp-java/manifest_mc.jsonl` | `eec694c4` |
| `test/owasp_sample.jsonl` | `be833139` |
| `test_realapp/manifest.jsonl` | `7489e9f0` |
| `test_realapp/manifest_mc.jsonl` | `88136f6a` |
| `test_realapp/sample.jsonl` | `5610264e` |
| `test_ai/sample.jsonl` | `16f98179` |
| `b7/ai_manifest.jsonl` | `6ada52e3` |

Không cần gửi: thư mục `labeling/` (file của sinh viên), kết quả DeepSeek, `.env`, credential.

## 5. Cài đặt

Môi trường của lần chạy đóng băng: Python 3.12.10, litellm 1.109.1, tree-sitter 0.26.1. Các lệnh dưới đây viết cho bash; trên Windows dùng Git Bash.

```bash
git clone https://github.com/tuanttn/VulnHunterX && cd VulnHunterX
git checkout exp/day13-tracks
python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pip install "litellm==1.109.1" "tree-sitter==0.26.1"
python -m pytest tests/test_exp_b11_test_gate.py tests/test_exp_b12_test_run.py tests/test_exp_b13_local_run.py --no-cov
```

Máy chủ mô hình, chọn một:

```bash
# vLLM, LM Studio, llama.cpp server (API tương thích OpenAI)
export OPENAI_BASE_URL=http://localhost:8000/v1
export OPENAI_API_KEY=local            # giá trị giả, server local không kiểm
# Ollama
export OLLAMA_API_BASE=http://localhost:11434
export OLLAMA_CONTEXT_LENGTH=32768     # đặt cho tiến trình ollama serve
```

Lưu ý:

- Biến phải đặt trong shell; runner không đọc `.env` để kiểm tra endpoint.
- Context length mặc định của Ollama nhỏ và prompt dài có thể bị cắt mà không báo lỗi. Đặt đủ lớn và ghi giá trị đã dùng.
- Client dùng `max_tokens` 4096 và timeout 180 giây mỗi request. Mô hình suy luận dài hoặc máy chậm có thể bị cắt hoặc hết giờ: kiểm tra ở bước smoke. Nếu phải đổi, báo lại trước, vì đó là thay đổi cấu hình.
- Mã nguồn được quét sẽ gửi tới endpoint. Runner từ chối OpenAI công khai và Ollama Cloud; máy chủ tự dựng ở xa phải do nhóm kiểm soát.

## 6. Cách chạy

Hai bước: `b12_test_run` (không có `--execute`) chỉ ghi file kế hoạch; `b13_local_run` đổi mô hình rồi chạy. **Không** chạy `b12_test_run --execute`: lệnh đó dành cho mô hình đóng băng trên Vertex.

### 6.1 Smoke trên dữ liệu development (20 alert, 300 run)

```bash
E=../exp-data; R=../local-results
python -m scripts.exp.b12_test_run --track owasp --results-root $R/plans/smoke \
  --manifest $E/work/dev/dev_manifest.jsonl --manifest-mc $E/work/dev/dev_manifest_mc.jsonl \
  --sample-list $E/work/smoke/smoke_ids.txt --ids-file $R/smoke_ids_run.txt --expect-size 20

python -m scripts.exp.b13_local_run --plan $R/plans/smoke/<file>_plan_test_plan.json \
  --provider openai --model <tên mô hình server phục vụ> --run-dir $R/<mô hình>/smoke \
  --level 1 --execute
```

Thêm `--dry-run` vào lệnh thứ hai để kiểm tra đường dẫn mà không gọi mô hình. Sau smoke, xem: tỉ lệ run lỗi, tỉ lệ Needs-More-Data, output có bị cắt không, giây mỗi run.

### 6.2 Ba track

```bash
for T in ai realapp owasp; do
  python -m scripts.exp.b12_test_run --track $T --results-root $R/plans/$T
done

python -m scripts.exp.b13_local_run --plan $R/plans/ai/<file>_plan_test_plan.json \
  --provider openai --model <tên> --run-dir $R/<mô hình>/test_ai --level 1 --execute
# tương tự cho realapp và owasp, mỗi lần một thư mục mới
```

- Runner dừng khi một cell có hơn 5% run vẫn lỗi sau retry (`--max-failed-share`). Không tự chạy tiếp: sửa nguyên nhân rồi chạy lại vào thư mục mới, hoặc chạy riêng cell còn thiếu bằng `argv` trong `local_plan.json` và ghi lại việc đó.
- Mỗi thư mục chạy có `local_plan.json`, checkpoint, call log và `SHA256SUMS`. Kiểm tra lại: `python -m scripts.exp.b12_test_run --verify <thư mục>`.

## 7. Gửi lại

Toàn bộ thư mục chạy (kèm `SHA256SUMS`), bản ghi mô hình ở mục 2.2, kết quả smoke, và các sự cố. Gửi qua kênh riêng, không commit.

## 8. Việc còn lại để hoàn chỉnh paper

| # | Việc | Phụ thuộc |
| --- | --- | --- |
| 1 | Chạy mô hình local: smoke, rồi ba track | dữ liệu mục 4 |
| 2 | Phân tích theo plan mục 7: OWASP có kiểm định; ứng dụng thực báo tỉ lệ với khoảng Wilson, tách theo nguồn, không p-value; AI chỉ báo tỉ lệ dismissal sai. Phân tích độ nhạy cho alert undecided | 1; kết quả DeepSeek |
| 3 | Kiểm tra script phân tích `b5_*` đọc được thư mục chạy local; chưa kiểm tra | 1 |
| 4 | Phân loại lỗi theo `failure_code_book.md` | 2 |
| 5 | Viết paper: bảng kết quả, threats to validity (nhãn do sinh viên, mô hình local ngoài freeze, OWASP bị gián đoạn) | 2–4 |
