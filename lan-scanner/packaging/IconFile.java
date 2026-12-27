package lanscan.desktop;

import javax.imageio.ImageIO;
import java.awt.image.RenderedImage;
import java.io.File;

/** Build step: writes the window icon to PNG files, so that the .exe gets the same one. */
class IconFile {
	public static void main(String[] args) throws Exception {
		for (int size : new int[] {16, 32, 48, 256})
			ImageIO.write((RenderedImage) Window.icon(size), "png", new File(args[0], size + ".png"));
	}
}
