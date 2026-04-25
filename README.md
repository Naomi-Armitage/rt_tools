# rt-tools
统一版 RT 工具仓库，合并了原来的三个项目：
- `rt_batch_local`：本地刷新 RT，并生成 Codex 可导入 JSON。
- `rt_batch`：基于 `fk.accgood.com/gpt` 页面流程的网络转换版。
- `rt-collector`：从文件或目录中提取 `rt_*`。
原项目目录可以继续保留；本目录是新的合并版入口。
## 环境要求
- Python 3.10+
- `requests`
安装依赖：
```powershell
python -m pip install -r requirements.txt
```
或者以可编辑模式安装命令入口：
```powershell
python -m pip install -e .
```
## 使用方式
### 本地刷新
```powershell
python rt_local.py
```
如果已经执行过 `python -m pip install -e .`，也可以运行：
```powershell
rt-local
```
### 网络转换
```powershell
python rt_web.py
```
或：
```powershell
rt-web
```
网络版运行时会提示输入 `CF_CLEARANCE` 和 `ACG_SHOP`，输出格式沿用原 `rt_batch`。
### 只提取 RT
```powershell
python rt_collect.py <input_file_or_dir> [output_file]
```
例如：
```powershell
python rt_collect.py rt_import extracted.txt
```
## 运行目录
合并版默认以当前命令所在目录作为运行目录，并在该目录下创建或使用：
- `rt_import/`
- `rt_import/manual_input.txt`
- `rt_import_backup/`
- `codex_output/`
- `convert_output/`
- `refreshed_rts/`
- `failed_rts/`
- `logs/`
- `rt_output.json`
建议在 `rt_tools` 目录里运行命令，避免输出散落到其他目录。
## 推荐迁移步骤
1. 先在 `rt_tools` 中运行本地版，确认输出与旧 `rt_batch_local` 一致。
2. 再运行网络版，确认 Cookie、转换结果和导出路径正常。
3. 确认稳定后，把旧目录中的历史输出按需复制到 `rt_tools`。
4. 最后再考虑归档或删除旧的三个项目目录。
## 说明
当前合并版保留了本地版和网络版各自的业务流程，并已把低风险重复逻辑抽成公共模块：
- `src/rt_tools/rt_extractor.py`：统一 RT 提取规则。
- `src/rt_tools/shared.py`：脱敏、文件名清理、原子写入、路径去重、JWT claims 提取等通用辅助函数。

后续还可以继续把日志初始化、路径配置、Codex 导出结构和导入源备份清理抽成更高层公共模块。
## License
MIT
