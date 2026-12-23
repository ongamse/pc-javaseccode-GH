package org.joychou.controller;

import com.fasterxml.uuid.Generators;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.UUID;

import org.joychou.security.SecurityUtil;


/**
 * File upload.
 *
 * @author JoyChou @ 2018-08-15
 */
@Controller
@RequestMapping("/file")
public class FileUpload {

    // Save the uploaded file to this folder
    private static final String UPLOADED_FOLDER = "/tmp/";
    private final Logger logger = LoggerFactory.getLogger(this.getClass());

    // uplaod any file
    @GetMapping("/any")
    public String index() {
        return "upload"; // return upload.html page
    }

    // only allow to upload pictures
    @GetMapping("/pic")
    public String uploadPic() {
        return "uploadPic"; // return uploadPic.html page
    }

    @PostMapping("/upload")
    public String singleFileUpload(@RequestParam("file") MultipartFile file,
                                   RedirectAttributes redirectAttributes) {
        if (file.isEmpty()) {
            // 赋值给uploadStatus.html里的动态参数message
            redirectAttributes.addFlashAttribute("message", "Please select a file to upload");
            return "redirect:/file/status";
        }

        try {
            // Get the file and save it somewhere (only the base name is used, confined to UPLOADED_FOLDER)
            byte[] bytes = file.getBytes();
            Path path = resolveInUploadDir(baseName(file.getOriginalFilename()));
            Files.write(path, bytes);

            redirectAttributes.addFlashAttribute("message",
                    "You successfully uploaded '" + path + "'");

        } catch (IOException e) {
            redirectAttributes.addFlashAttribute("message", "upload failed");
            logger.error(e.toString());
        }

        return "redirect:/file/status";
    }

    @GetMapping("/status")
    public String uploadStatus() {
        return "uploadStatus";
    }

    // only upload picture
    @PostMapping("/upload/picture")
    @ResponseBody
    public String uploadPicture(@RequestParam("file") MultipartFile multifile) throws Exception {
        if (multifile.isEmpty()) {
            return "Please select a file to upload";
        }

        String fileName = multifile.getOriginalFilename();
        if (fileName == null || fileName.lastIndexOf('.') < 0) {
            logger.error("[-] Suffix error: missing file name or suffix");
            return "Upload failed. Illeagl picture.";
        }
        String Suffix = fileName.substring(fileName.lastIndexOf('.')); // 获取文件后缀名
        String mimeType = multifile.getContentType(); // 获取MIME类型

        // 判断文件后缀名是否在白名单内  校验1
        String[] picSuffixList = {".jpg", ".png", ".jpeg", ".gif", ".bmp", ".ico"};
        String safeSuffix = null; // allowlisted constant, never user data
        for (String white_suffix : picSuffixList) {
            if (Suffix.toLowerCase().equals(white_suffix)) {
                safeSuffix = white_suffix;
                break;
            }
        }
        if (safeSuffix == null) {
            logger.error("[-] Suffix error: " + SecurityUtil.replaceSpecialStr(Suffix));
            return "Upload failed. Illeagl picture.";
        }

        // Generated server-side file name (UUID + allowlisted suffix), confined to UPLOADED_FOLDER
        File excelFile = convert(multifile, safeSuffix);
        if (excelFile == null) {
            return "Upload failed";
        }


        // 判断MIME类型是否在黑名单内 校验2
        String[] mimeTypeBlackList = {
                "text/html",
                "text/javascript",
                "application/javascript",
                "application/ecmascript",
                "text/xml",
                "application/xml"
        };
        for (String blackMimeType : mimeTypeBlackList) {
            // 用contains是为了防止text/html;charset=UTF-8绕过
            if (SecurityUtil.replaceSpecialStr(mimeType).toLowerCase().contains(blackMimeType)) {
                logger.error("[-] Mime type error: " + mimeType);
                deleteFile(excelFile);
                return "Upload failed. Illeagl picture.";
            }
        }

        // 判断文件内容是否是图片 校验3
        boolean isImageFlag = isImage(excelFile);
        deleteFile(excelFile);

        if (!isImageFlag) {
            logger.error("[-] File is not Image");
            return "Upload failed. Illeagl picture.";
        }

        // Save under a generated name (UUID + allowlisted suffix); never use the client-supplied name
        Path path = resolveInUploadDir(Generators.timeBasedGenerator().generate() + safeSuffix);
        try {
            Files.write(path, multifile.getBytes());
        } catch (IOException e) {
            logger.error(e.toString());
            return "Upload failed";
        }

        logger.info("[+] Safe file. Suffix: {}, MIME: {}", safeSuffix, mimeType);
        logger.info("[+] Successfully uploaded {}", path);
        return String.format("You successfully uploaded '%s'", path);
    }

    private void deleteFile(File delFile) {
        if (delFile != null && delFile.isFile()) {
            if (delFile.delete()) {
                logger.info("[+] " + delFile + " delete successfully!");
                return;
            }
        }
        logger.info(delFile + " delete failed!");
    }

    /**
     * Strip any directory components from a client-supplied file name.
     */
    private static String baseName(String originalName) {
        if (originalName == null) {
            return "";
        }
        String name = originalName.replace('\\', '/');
        return name.substring(name.lastIndexOf('/') + 1);
    }

    /**
     * Resolve a file name inside UPLOADED_FOLDER and make sure the normalized result stays inside it.
     */
    private static Path resolveInUploadDir(String fileName) throws IOException {
        Path base = Paths.get(UPLOADED_FOLDER).toAbsolutePath().normalize();
        if (fileName == null || fileName.isEmpty() || fileName.indexOf('\0') >= 0) {
            throw new IOException("Illegal file name");
        }
        Path resolved = base.resolve(fileName).normalize();
        if (!resolved.startsWith(base) || resolved.equals(base)) {
            throw new IOException("Illegal file path");
        }
        return resolved;
    }

    /**
     * 为了使用ImageIO.read()
     *
     * 不建议使用transferTo，因为原始的MultipartFile会被覆盖
     * https://stackoverflow.com/questions/24339990/how-to-convert-a-multipart-file-to-file
     */
    private File convert(MultipartFile multiFile, String safeSuffix) throws Exception {
        UUID uuid = Generators.timeBasedGenerator().generate();
        // 随机生成一个同后缀名的文件
        File convFile = resolveInUploadDir(uuid + safeSuffix).toFile();
        boolean ret = convFile.createNewFile();
        if (!ret) {
            return null;
        }
        try (FileOutputStream fos = new FileOutputStream(convFile)) {
            fos.write(multiFile.getBytes());
        }
        return convFile;
    }

    /**
     * Check if the file is a picture.
     */
    private static boolean isImage(File file) throws IOException {
        BufferedImage bi = ImageIO.read(file);
        return bi != null;
    }
}
