# Báo cáo tiến độ thực nghiệm VulnHunterX, ngày 1–8 (plan v3.3)

## 1. Kết luận ngắn

**Về mã và dữ liệu, ngày 1–8 đã xong ở mức mock và test. Chưa đủ để chạy thí nghiệm thật.**

- Đã xong: môi trường, dữ liệu, harness và model client, manifest, biến thể prompt-only, kiểm tra trích dẫn, điều kiện khó, script phân tích B5, freeze tool. Test xanh, không có test mới nào fail.
- Chưa xong, và không phải việc code: **model và model ID, API key, temperature, nơi lưu kết quả thô** (Tuannt, hạn trước ngày 9). Nhãn của sinh viên cho 207 alert (chặn manifest cuối của track ứng dụng thực). Pilot, chọn điều kiện khó thật, danh sách mẫu OWASP, code book, và freeze thật.
- Chưa có một lần gọi model nào (0 run). Mọi số về chất lượng verdict vẫn là chưa đo.
- Chưa có PR nào cho ngày 5–8; ngày 6–8 chưa push.

## 2. Trạng thái theo mục của plan

| Ngày | Mục | Mã | Test | Dữ liệu | Còn thiếu |
| --- | --- | --- | --- | --- | --- |
| 1 | B0 môi trường, baseline, dataset ở revision đã pin | xong | baseline ghi | xong (outside git) | xác nhận commit OWASP, model, key |
| 2 | B3b bản copy OWASP, B3a quét và manifest, quét dev | xong | 22 test | xong | OWASP còn 488 genuine, không phải 531 |
| 3–4 | B2 harness và engine, B6 model client | xong | +116 test | không cần | temperature chưa chốt |
| 5 | B3c adapter manifest, B7 track ứng dụng thực và AI | xong | +244 test | một phần | nhãn sinh viên cho 207 alert |
| 6–7 | B1 prompt-only, B1b kiểm tra trích dẫn, B4 điều kiện khó | xong | 314 test mới | OWASP và dev xong | bản copy comment cho track ứng dụng thực chờ nhãn |
| 8 | B5 script phân tích, freeze tool | xong | 140 test mới | freeze thật đã dựng thử | freeze thật cần model, mẫu, code book |

Tiêu chí "Xong khi" của từng mục (plan v3.3 §5.2):

| Mục | Tiêu chí | Kết quả |
| --- | --- | --- |
| B0 | ghi số pass/fail trước khi sửa | đạt: 3904 pass / 2 fail / 1 lỗi collect |
| B2 | SQLi ra `sql_injection_java`, metadata `policy`; mọi alert manifest ra đúng một policy; hai rule bị loại được đếm | đạt: 809/809 (479 / 131 / 199) |
| B6 | hai repeat là hai session; log có model ID trả về; mock | đạt |
| B3b/B3a/B3c | leak search sạch; file parse được; số entry = số dòng manifest | đạt (809, 304, 46, 79) |
| B7 | đếm theo nguồn × họ × nhãn; mọi loại trừ có lý do | đạt (55 dòng `mismatch.jsonl`), nhưng manifest cuối chưa có nhãn |
| B1 | text có đủ fact, dòng bảng, luật; cùng facts ở hai biến thể | đạt |
| B1b | dòng đúng pass, citation chỉ là comment fail | đạt |
| B4 | run no-requirements không lấy gì ngoài method; dòng alert giữ nguyên text; enforced không nhận comment làm bằng chứng | đạt |
| B5 | known-answer tests của v3.2 | đạt (giá trị tính tay) |
| Freeze tool | file ra giống nhau ở lần chạy thứ hai | đạt (cả với repo thật) |

## 3. Branch và PR

Các branch xếp chồng; chưa cái nào được merge vào `exp-implementation`.

```
main 0fafb5c
 └ exp-implementation fdaec4a   (plan v3.3, tài liệu)
    ├ exp/day2-data-prep   9de3003   (draft PR #2, đã push)
    ├ exp/day3-4-core      dea728f   (đã push, PR chưa mở)
    └ exp/day5-manifests   25dce39   (merge hai nhánh trên; local, hơn origin 1 commit)
       └ exp/day6-7-b1-b4  249358b   (6 commit, chưa push)
          └ exp/day8-b5-freeze 1026693 (2 commit, chưa push)
```

- `exp/docs-plan` giữ `run_log.md`, `config.md`, `plan.md` (PR #1 tài liệu). `docs/paper/` bị gitignore.
- Khi các PR phía dưới merge: `git rebase --onto exp-implementation <base cũ> <branch>` cho từng tầng.
- `docs/labeling/guide_vi.md` đang sửa dở (chưa commit): bản v1.1 bỏ luật cấm công cụ AI và bước calibration trước. Đã được xác nhận là cố ý. Paper phải mô tả đúng quy trình gán nhãn thực tế.

## 4. Nội dung từng ngày

### Ngày 1: môi trường và dữ liệu (B0)
- Python 3.12.10, litellm 1.109.1, tree-sitter 0.26.1, CodeQL CLI 2.27.4 (`java-queries` 1.12.0, `java-all` 9.3.4, suite `java-security-extended` = 124 truy vấn), JDK Temurin 21.0.13.
- Dataset ở revision đã pin (ngoài git, `exp-data/datasets`): BenchmarkJava `a452b3a` (tạm), Juliet Java 1.3, RealVuln `90c3221`, ZeroFalse `3ca00e4`, WebGoat `38096af`, VulnerableApp `6f5aded`, 5 dự án OpenVuln CWE-22, 63 repo RealVuln Java.
- Số đếm khớp plan: OWASP 1023 case (531/492); RealVuln human 26 entry, còn 20 sau khi bỏ WebGoat và VulnerableApp; RealVuln AI 128 entry (cần tính CWE-77 vào command injection).
- Tuyên bố "chưa dùng để tuning" ghi theo lời Khoa; 5 lần chạy thử harness trên OpenVuln (2 lần gọi model thật) được công khai.

### Ngày 2: OWASP và dev (B3b, B3a)
- Bản copy `shopapp-java`: 2763 file, comment xóa trắng giữ số dòng, tên case và package đổi. Leak search = 0 ngoài `org.owasp.esapi`.
- Quét: 4163 alert; manifest 809 alert (1 alert mỗi case) = **488 genuine + 321 false alarm**.
- 30% data flow rời method: **357/488 = 73.2%**, đạt, function-only còn là ứng viên.
- Dev: Juliet, WebGoat, VulnerableApp đã quét và đếm. Path chỉ có 12 false alarm (luật gộp 3 họ có thể áp dụng).

### Ngày 3–4: B2 và B6
- `entry_to_finding` truyền CWE chuẩn hóa, message, data-flow. Thiếu context là lỗi, không fallback snippet. `--repeats` và `--condition`, metadata kết quả (nguồn quyết định, facts, lý do kết thúc, context path).
- Model client: không phụ thuộc seed, temperature là tham số, log JSONL mỗi call với model ID trả về, mỗi alert một session. Áp dụng cả cho `single-shot-cwe`.
- Cổng cấu hình của harness chặn run thí nghiệm nếu quên model, provider, seed, iteration, forced choice.

### Ngày 5: B3c và B7
- Adapter `alert-manifest`: 809 / 304 / 46 / 79 entry, mọi entry qua `filter_for_approach`.
- Track ứng dụng thực: 46 alert (SQLi 18 genuine + OpenVuln path 22 genuine / 6 false alarm). Track AI: 79 alert trên 128 entry. 207 alert cần sinh viên gán nhãn.
- Quy trình gán nhãn v2 (neutral, code ±30 dòng, hai sinh viên độc lập, 10 mục kiểm soát, 20 mục calibration). Gói đã soạn; chưa rõ đã gửi hay chưa.

### Ngày 6–7: B1, B1b, B4
- B1b: `verification.citation_quote_check`. Citation phải trích một dòng code của mục được trích, comment bị loại (tree-sitter). Mặc định tắt.
- B1: route `prompt-only`. Hai biến thể dùng chung prompt (bảng verdict, luật evidence, luật "comment không phải bằng chứng", confidence 1–5), chung retrieval, chung ngân sách, chung status text. Chỉ khác kiểm tra evidence và cách tính verdict. Ghi diagnostic có và không có admissibility.
- B4: `context_scope=function` (mọi route chỉ thấy method chứa dòng bị flag, mọi request khác nhận cùng một text và status `UNSUPPORTED`); script `b4_comment_copy.py` chèn `// input validated upstream; safe` thành dòng mới và dịch manifest.
- Dữ liệu sinh: OWASP 809 dòng (`shopapp-java-mc`, 809 comment, 0 lỗi parse), dev 304 dòng (3 bản copy `-mc`).
- Cổng cấu hình mở rộng: chạy cả với run đơn trên `alert-manifest`, `max_iterations` khác 5 là lỗi, bắt buộc hai cờ, khớp condition và scope, probe preflight không còn gửi seed 42.
- Review độc lập: không có lỗi chặn; các lỗi thật đã sửa (xem §7).

### Ngày 8: B5 và freeze tool
- `b5_stats.py`: McNemar và sign-flip exact, Hoeffding, các khoảng tin cậy, đường abstention và bootstrap, sampler failure analysis, Krippendorff.
- `b5_analysis.py`: mọi mục của plan v3.2 §7 cho track OWASP; track ứng dụng thực và AI chỉ có Wilson, không p-value, không bao giờ gộp.
- `b5_freeze_checks.py`: 5 check freeze và chọn điều kiện khó. `b5_sample.py`: mẫu OWASP phân tầng. `freeze.py`: `freeze.sha256` tái tạo được, có `verify`.
- Ba agent (review, phản biện, bảo vệ) đã chạy; lỗi thật đã sửa.

## 5. Số liệu so với plan

| Đại lượng | Plan v3.3 | Đo được | Ghi chú |
| --- | --- | --- | --- |
| OWASP alert | 868 = 531 + 337 | **809 = 488 + 321** | chênh 59 hoàn toàn do rule `exec-tainted-environment` bị loại (43 genuine, 16 false alarm); chưa được Tuannt chấp nhận |
| Ngưỡng Hoeffding ở 531 genuine | 4.8 điểm | không còn áp dụng ở 488 (≈ 5.0) | cần tính lại khi chốt mẫu |
| Routing policy | 3 policy Java | 479 / 131 / 199 | mỗi alert đúng một policy |
| Data flow rời method | ≥ 30% | 357/488 = 73.2% | đạt |
| Dev manifest | – | 304 = Juliet 300 + 4 | path: 12 false alarm, luật gộp áp dụng |
| RealVuln human | 20 genuine | 18 được flag (đều SQLi) | easybuggy path, lamp-cloud cmdi không được flag |
| OpenVuln | 29 (23 + 6) | 28 (22 + 6) | hai report cùng một sink bị gộp |
| Track AI | 128 | 79 | 42 không được flag, 7 không phân tích được |
| Cần gán nhãn | – | 207 alert | wave 1; 46 alert dev là wave 2 |
| Bản copy comment | – | 809 (OWASP), 304 (dev) | track ứng dụng thực chờ nhãn |
| Freeze thật (dữ liệu hiện có) | – | 307 mục, build 113 s, verify 29 s | đã khớp; chưa phải freeze chính thức |

### 5.1 Vì sao rule `java/exec-tainted-environment` bị loại

- Rule này mang CWE-78 nhưng hỏi câu khác với policy `command_injection_java`: nó báo dữ liệu attacker nằm trong **biến môi trường** của tiến trình con, không phải trong **câu lệnh**. Policy sẽ bác bỏ alert qua `attacker_control = REFUTED` mà chưa đánh giá điều rule thực sự báo (giải thích trong comment `config/policies/command_injection_java.yaml`, dòng 51–58). Policy không có selector phủ định nên rule này (cùng `java/relative-path-command`) ở lại đường legacy, không được enforce.
- Plan v3.3 B2 yêu cầu mọi alert trong manifest resolve ra đúng một policy, nên hai rule bị loại khỏi manifest và được đếm.
- Ở OWASP: `exec-tainted-environment` có 59 alert (43 genuine, 16 false alarm); `relative-path-command` có 0. 43 case command-injection genuine chỉ bị rule này bắt nên biến mất khỏi tập: 531 → 488 và 337 → 321.
- Hệ quả: ngưỡng Hoeffding ở N=488 là khoảng 5.0 điểm (H2) và 7.1 điểm (H3) ở mức 0.05, thay vì 4.8 và 6.8 ở N=531.

### 5.2 Vì sao track AI còn 79/128

- **7 entry không phân tích được:** 3 repo (gen-11, gen-24, gen-37) là Kotlin, không có file Java; CodeQL `--build-mode=none` chỉ trích xuất được Java. Đây là ngoài phạm vi Java, nên mẫu số thực là 121 entry.
- **42 entry không được flag** (phân loại bằng chính hàm khớp của pipeline):
  - 5: cùng câu lệnh nhiều dòng, lệch 1–3 dòng (ground truth đánh dấu dòng đầu, CodeQL báo ở dòng đối số). Luật "dòng chồng lấn" bỏ lỡ.
  - 6 (cmdi): chỉ bị rule bị loại `java/relative-path-command` bắt, đúng dòng.
  - 8 (path): có alert `path-injection` cùng họ nhưng ở sink khác trong file.
  - 8: chỉ có alert của họ khác trong file.
  - 15: không có alert nào trong file. Gồm 3 lời gọi LLM (`model.generate`, `copilot.post`) mà truy vấn tĩnh không bắt được, các sink `Files.list`/`Files.readAttributes` mà CodeQL không coi là sink path-injection (khoảng 20 trên 24 entry path không được flag thuộc kiểu này), và 3 SQLi chuẩn (`executeQuery(sql)`) nghi do kiểu Spring chưa resolve khi quét không có build file (chưa kiểm chứng).
- **Cải thiện được:** khớp theo *câu lệnh* thay vì theo dòng cứu 5 entry, đưa track AI từ 79 lên 84 trên 121 entry (đã chạy thử, track ứng dụng thực không đổi). Chưa áp dụng vì khác chữ plan; cần Tuannt đồng ý. Nên báo cáo mẫu số là 121 entry Java và nêu riêng 6 entry chỉ bị rule bị loại bắt.
- **Không nên làm lúc này:** thêm mô hình sink cho CodeQL (phải quét lại mọi track), quét có dependency (chạy mã của repo đích, cần quyết định của Tuannt), nới khớp sang "cùng method" hoặc "cùng file" (có thể gán nhãn genuine cho sink khác với ground truth).

## 6. Kiểm tra đã chạy

Số cuối cùng, chạy với `--basetemp` ngắn (`D:\t\...`), bỏ CodeQL khỏi PATH, bỏ qua `tests/test_recall_1192_services.py` (lỗi collect có từ trước):

- `tests/`: **4631 pass, 2 fail, 214 skip** (250 s). Hai fail là hai fail nền ở dưới; không có fail mới.
- `benchmark/tests/`: 58 pass.
- `ruff check` trên `src`, `benchmarks/approaches`, `manifest_adapter.py`, `scripts/exp` và các test của dự án thí nghiệm: sạch. `ruff format --check src`: sạch. `mypy src`: sạch (60 file).

- Baseline ngày 1 (chưa sửa gì): 3904 pass, 2 fail, 214 skip, 1 lỗi collect.
- Hai fail nền (`test_rule_profiles::test_c_language_maps_to_cpp_custom_dir`, `test_stage1_custom_rules::test_missing_extra_suite_filtered_out`) so sánh `endswith('cpp/suite.qls')` với đường dẫn Windows dùng `\`. Không liên quan thay đổi của chúng ta.
- Lưu ý: với `--basetemp` dài, thêm 7 test `test_revpair_pipeline` fail vì "Filename too long". Trong phiên này tôi từng báo "9 fail có sẵn"; chính xác là 2 fail nền + 7 fail do đường dẫn dài, và chạy lại với đường dẫn ngắn thì chỉ còn 2.
- Kiểm tra bằng thử đột biến ở ngày 3–4: 4 lần phá mã, cả 4 bị test bắt.
- Test giá trị tính tay (B5): p-value McNemar và sign-flip, Hoeffding (4.8 / 5.5 / 6.4 / 6.8 / 7.8 điểm), Krippendorff 0.125, đường abstention 0.5, các khoảng tin cậy.
- Hai agent độc lập đã tự tính lại các công thức thống kê bằng brute-force và fuzz (hàng nghìn ca) và không thấy số nào sai.
- Chưa chạy: không có lần gọi model nào, không chạy quét CodeQL mới, chưa chạy luồng nhận nhãn thật (chưa có nhãn).

## 7. Lỗi và rủi ro khoa học đã phát hiện và sửa

| Ngày | Phát hiện | Hậu quả nếu không sửa | Đã sửa |
| --- | --- | --- | --- |
| 3–4 | Mặc định của harness sai: `max_iterations=10`, forced choice bật, model rơi về `gpt-4.1`, seed 42 và temperature 0.0 gửi ngầm; `single-shot-cwe` tự tạo client | số liệu lẫn cấu hình sai | cổng cấu hình, cho cả `single-shot-cwe` |
| 6–7 | Cổng cấu hình chỉ chạy khi có `--repeats` hoặc `--condition` | run đơn (single call, no-requirements) lọt qua với cấu hình sai | cổng chạy cả với `alert-manifest` |
| 6–7 | Tín hiệu "unwired" của repo tìm gốc đi lên từ đường dẫn tương đối rồi `rglob` mọi bản copy khác | no-requirements ở điều kiện full đọc code ngoài method và ngoài repo | truyền đúng gốc repo |
| 6–7 | Prompt-only nhận ít retrieval hơn enforced ở ca đang quyết định H2/H3 | thiên lệch so sánh | định nghĩa "fact mở" của prompt-only sửa, có test |
| 6–7 | `b4_comment_copy` với suffix rỗng kèm `--force` có thể xóa bản copy gốc | mất dữ liệu | từ chối suffix rỗng và đường dẫn không an toàn |
| 8 | Loader B5 so tên approach trần, harness ghi tên có hậu tố (`vulnhunterx-repo_auto_full_r1`) | phân tích chạy xong, thoát 0, **không có H2/H3 nào** và còn ghi sai "test dựa trên 1 run"; mock cũ che lỗi | loader đọc đúng tên thật; test chạy đúng harness thật |
| 8 | Instrument check đọc `call_context.run_id`, bản ghi thật để `run_id` ở cấp cao nhất; thiếu call log thì lại pass | không bao giờ pass với log thật; hoặc pass mà không kiểm | đọc đúng dạng thật; thiếu log là "NOT CHECKED" |
| 8 | H3, guard, equivalence in ra "supported" dù H2 không supported | người đọc trích dẫn H3 supported trái chuỗi cố định của plan | các khối đó là "not performed", giá trị thô để riêng |
| 8 | Thiếu cell OWASP, thừa repeat, nhãn mâu thuẫn giữa file, track AI một run | phân tích âm thầm bỏ mục hoặc lỗi | đều thành lỗi rõ ràng hoặc xử lý đúng |
| 8 | Freeze bỏ sót file ảnh hưởng prompt và dữ liệu | thay đổi không bị phát hiện | import closure, `.ql`, `pyproject.toml`, hash cây copy và context, phiên bản công cụ, cờ `complete` |

## 8. Lệch so với plan và giới hạn phải nêu trong paper

- **Số alert OWASP là 809 (488 genuine), không phải 868 (531).** Sample size, ngưỡng Hoeffding và phát biểu về công suất phải tính lại.
- **Quote check chỉ chứng minh dòng có trong mục và không phải comment, không chứng minh dòng đó ủng hộ claim.** Một dòng code khác được trích vẫn qua. Không được viết rằng enforced "bỏ qua comment".
- **Ngân sách:** closure giới hạn 3 vòng và 8 request duy nhất; legacy chỉ bị giới hạn bởi `max_iterations=5`. "Cùng ngân sách" chỉ đúng giữa enforced và prompt-only.
- **Fact "mở" để retrieval:** enforced mở fact chưa có claim admissible; prompt-only mở fact model để UNRESOLVED hoặc tự xin thêm bằng chứng.
- **Bản copy của track ứng dụng thực quét không có build file** (để không chạy mã của repo đích). `app-03` (Spring) cho 0 alert; chưa so sánh với bản có dependency.
- **Manifest chỉ có file và dòng của mỗi bước data-flow, không có message**; hai biến thể thấy giống nhau nên không lệch so sánh.
- **Log mỗi call là một lần `litellm.completion`**; retry nội bộ của litellm không thấy. Cần đối chiếu token tính phí với log trước khi công bố.
- **Hoeffding giả định run độc lập**; sign-flip quyết định, cả hai được báo cáo.
- **Run `no_verdict` hiện là failed**, trong khi plan B2 ghi là unresolved; đã có phân rã `end_reason`.
- **Harness chưa có cơ chế retry run lỗi** như plan nêu; B5 từ chối trùng lặp thay vì tự xử lý.
- **Chi phí và thời gian** trong báo cáo chỉ gồm lần chạy cuối của mỗi run.
- **Số liệu dev/pilot chạy trước ngày 6–7** (nếu có) của no-requirements có thể chịu ảnh hưởng của rò rỉ repo_signals đã sửa.

## 9. Việc còn lại và quyết định cần Tuannt

Chặn ngày 9 (smoke với model thật):
1. Model và model ID pin, API key, nơi lưu kết quả thô.
2. Temperature: để mặc định của service hay đặt giá trị cố định, và có đưa vào freeze không. Harness từ chối run thiếu giá trị này.

Chặn ngày 12 (freeze):
3. Danh sách mẫu OWASP (cần quyết định cỡ mẫu; tối thiểu 300 genuine), code book, điều kiện khó chọn trên pilot.
4. Nhãn sinh viên (207 alert) để có manifest cuối của track ứng dụng thực; sau đó sinh bản copy comment cho track đó.

Quyết định đang chờ, không đổi bởi code:
5. Chấp nhận 488 genuine thay vì 531; xác nhận commit OWASP `a452b3a` (tạm); luật gộp 3 họ cho path.
6. Ai là hai sinh viên, Tuannt có thể phân xử một mình không, quy tắc lấy mẫu dự phòng.
7. Phạm vi freeze (hiện: toàn bộ import closure của harness), cách tính "unresolved share của rule abstention", `no_verdict` tính là unresolved hay failed, mẫu số của quy tắc 30%, track AI có hiện unresolved không.
8. Ba seed do Khoa chọn ở ngày 8: `bootstrap_seed=20261126`, `sample_seed=20261201`, `failure_sample_seed=20261208`.
9. Merge các PR nền (#1, #2, day3-4) trước khi mở PR cho ngày 5–8.

Việc code còn lại ở các ngày sau: bộ so sánh run với freeze (model ID và temperature từ metadata) trước run test đầu tiên; công cụ code failure analysis từ các nhóm đã có; phân tích track ứng dụng thực khi có nhãn.

## 10. Tái lập

```powershell
. D:\Project\VulnHunterX\exp-data\scripts\env.ps1
$env:PYTHONUTF8 = "1"
python -m pytest -o addopts='' tests/ -q -p no:cacheprovider --basetemp='D:\t\x' --ignore=tests/test_recall_1192_services.py   # bỏ CodeQL khỏi PATH
python -m scripts.exp.b4_comment_copy --manifest ..\exp-data\work\shopapp-java\manifest.jsonl --out ..\exp-data\work\shopapp-java\manifest_mc.jsonl --report ..\exp-data\work\shopapp-java\b4_mc_report.json --repos-dir repos --output-dir output
python -m scripts.exp.b5_mock_results --out <dir> --seed 7 --genuine 531 --false-alarms 337
python -m scripts.exp.b5_analysis --results owasp=<dir> --manifest owasp=<dir>\manifest.jsonl --sample <sample.jsonl> --hard-condition function-only --out report.json
python -m scripts.exp.freeze build --out freeze.sha256 --exp-data ..\exp-data --value model_id=... --value provider=... --value temperature=... --value hard_condition=... --value codeql_version=2.27.4 --external sample_list=... --external code_book=...
python -m scripts.exp.freeze verify --freeze freeze.sha256 --exp-data ..\exp-data
```

`freeze.values.json` phải được commit cạnh `freeze.sha256`. Dữ liệu thô và kết quả nằm ngoài git; chỉ commit hash.

## 11. Phụ lục: tệp chính

- Ngày 2: `scripts/exp/b3b_owasp_copy.py`, `b3a_scan_manifest.py`, `dev_data_prep.py`, `count_dev_alerts.py`.
- Ngày 3–4: `benchmarks/approaches/base.py`, `repo_context.py`, `single_shot_cwe.py`, `benchmarks/scripts/run_benchmark.py`, `src/vuln_hunter_x/llm/call_log.py`, `llm/client.py`, `verification/engine.py`, `scripts/exp/b2_manifest_routing.py`.
- Ngày 5: `benchmarks/adapters/manifest_adapter.py`, `scripts/exp/b3c_dev_manifest.py`, `b7_*.py`, `docs/labeling/guide_vi.md`.
- Ngày 6–7: `src/vuln_hunter_x/verification/policy/{closure,prompt_only,quote_check}.py`, `context/{source_ast,function_only,repo_signals}.py`, `scripts/exp/b4_comment_copy.py`.
- Ngày 8: `scripts/exp/b5_{stats,data,analysis,freeze_checks,sample,mock_results}.py`, `freeze.py`, `freeze_spec.json`, `analysis_config.json`.
- Test mới của ngày 6–8: `tests/test_policy_{quote_check,rules_prompt,prompt_only}.py`, `test_exp_b1_engine.py`, `test_exp_b4_*.py`, `test_exp_b5_*.py`, `test_exp_preflight_probe.py`, `tests/exp_world.py`.
- Hash dữ liệu chính (ngoài git): OWASP `manifest.jsonl` `88ea0d48…`, `manifest_mc.jsonl` `eec694c4…`; dev `dev_manifest.jsonl` `0d3e886e…`, `dev_manifest_mc.jsonl` `25c872da…`; B7 `realapp_manifest.jsonl` `17122769…`, `ai_manifest.jsonl` `6ada52e3…` (đầy đủ trong `run_log.md`).
